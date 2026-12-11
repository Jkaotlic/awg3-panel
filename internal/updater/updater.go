// Package updater checks GitHub Releases for newer awg3-panel versions and
// queues validated update requests for the host systemd.path updater service.
package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Jkaotlic/awg3-panel/internal/atomicfile"
)

const (
	DefaultRepo       = "Jkaotlic/awg3-panel"
	DefaultAPIBase    = "https://api.github.com"
	DefaultStateDir   = "/var/lib/awg3panel"
	DefaultSystemdDir = "/etc/systemd/system"
	DefaultLibexecDir = "/usr/local/libexec/awg3panel"
	DefaultCacheTTL   = 6 * time.Hour

	requestFilename = "update.request.json"
	statusFilename  = "update.status.json"

	maxReleaseJSONBytes = 128 << 10
	maxBuildInfoBytes   = 4 << 10
	maxStatusFileBytes  = 16 << 10
	maxNotesRunes       = 2000
)

var (
	// ErrInvalidTag reports a release tag that does not match ^v\d+\.\d+\.\d+$.
	ErrInvalidTag = errors.New("некорректный тег релиза (ожидается vX.Y.Z)")
	// ErrUpdaterNotInstalled reports missing systemd.path/service or updater script on host.
	ErrUpdaterNotInstalled = errors.New("сервис автообновления не установлен на хосте")
	// ErrUpdateInProgress reports an already queued or running update.
	ErrUpdateInProgress = errors.New("обновление уже поставлено в очередь или выполняется")

	tagRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
)

// Options configures a Manager instance.
type Options struct {
	CurrentVersion string
	Repo           string
	APIBase        string
	StateDir       string
	SystemdDir     string
	LibexecDir     string
	HTTPClient     *http.Client
	CacheTTL       time.Duration
	Now            func() time.Time
}

// StatusReport describes the current version, cached/fetched latest GitHub release,
// host updater availability, and current update state.
type StatusReport struct {
	CurrentVersion   string `json:"current_version"`
	LatestTag        string `json:"latest_tag,omitempty"`
	ReleaseName      string `json:"release_name,omitempty"`
	ReleaseURL       string `json:"release_url,omitempty"`
	PublishedAt      string `json:"published_at,omitempty"`
	EngineVersion    string `json:"engine_version,omitempty"`
	GoToolchain      string `json:"go_toolchain,omitempty"`
	Notes            string `json:"notes,omitempty"`
	UpdateAvailable  bool   `json:"update_available"`
	UpdaterInstalled bool   `json:"updater_installed"`
	CheckError       string `json:"check_error,omitempty"`
	CheckedAt        string `json:"checked_at,omitempty"`
	State            string `json:"state"`
	TargetTag        string `json:"target_tag,omitempty"`
	PrevVersion      string `json:"prev_version,omitempty"`
	Step             string `json:"step,omitempty"`
	Message          string `json:"message,omitempty"`
	LogTail          string `json:"log_tail,omitempty"`
	UpdatedAt        string `json:"updated_at,omitempty"`
}

type releaseCache struct {
	fetchedAt     time.Time
	latestTag     string
	releaseName   string
	releaseURL    string
	publishedAt   string
	engineVersion string
	goToolchain   string
	notes         string
}

type applyRequest struct {
	TargetTag   string `json:"target_tag"`
	RequestedAt string `json:"requested_at"`
	RequestedBy string `json:"requested_by,omitempty"`
}

type daemonStatus struct {
	State       string `json:"state"`
	TargetTag   string `json:"target_tag,omitempty"`
	PrevVersion string `json:"prev_version,omitempty"`
	Step        string `json:"step,omitempty"`
	Message     string `json:"message,omitempty"`
	LogTail     string `json:"log_tail,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

type githubRelease struct {
	TagName     string        `json:"tag_name"`
	Name        string        `json:"name"`
	HTMLURL     string        `json:"html_url"`
	PublishedAt string        `json:"published_at"`
	Body        string        `json:"body"`
	Draft       bool          `json:"draft"`
	Prerelease  bool          `json:"prerelease"`
	Assets      []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// Manager checks GitHub releases and manages update requests/status files.
type Manager struct {
	currentVersion string
	repo           string
	apiBase        string
	stateDir       string
	systemdDir     string
	libexecDir     string
	client         *http.Client
	cacheTTL       time.Duration
	now            func() time.Time

	checkMu sync.Mutex
	mu      sync.Mutex
	cached  *releaseCache
	lastErr string
}

// New constructs an updater Manager with sensible defaults.
func New(opts Options) *Manager {
	repo := strings.TrimSpace(opts.Repo)
	if repo == "" {
		repo = DefaultRepo
	}
	apiBase := strings.TrimRight(strings.TrimSpace(opts.APIBase), "/")
	if apiBase == "" {
		apiBase = DefaultAPIBase
	}
	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" {
		stateDir = DefaultStateDir
	}
	systemdDir := strings.TrimSpace(opts.SystemdDir)
	if systemdDir == "" {
		systemdDir = DefaultSystemdDir
	}
	libexecDir := strings.TrimSpace(opts.LibexecDir)
	if libexecDir == "" {
		libexecDir = DefaultLibexecDir
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = DefaultCacheTTL
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	cur := strings.TrimSpace(opts.CurrentVersion)
	if cur == "" {
		cur = "dev"
	}
	return &Manager{
		currentVersion: cur,
		repo:           repo,
		apiBase:        apiBase,
		stateDir:       stateDir,
		systemdDir:     systemdDir,
		libexecDir:     libexecDir,
		client:         client,
		cacheTTL:       cacheTTL,
		now:            now,
	}
}

// ValidTag reports whether tag strictly matches ^v[0-9]+\.[0-9]+\.[0-9]+$.
func ValidTag(tag string) bool {
	return tagRe.MatchString(tag)
}

// IsNewer reports whether latest is a valid release tag strictly newer than current.
// Unparseable or "dev" current versions return false so development builds are not
// flagged as needing release downgrades/overwrites automatically.
func IsNewer(current, latest string) bool {
	if !ValidTag(latest) {
		return false
	}
	curVer, ok := parseSemver(current)
	if !ok {
		return false
	}
	latVer, ok := parseSemver(latest)
	if !ok {
		return false
	}
	for i := 0; i < 3; i++ {
		if latVer[i] > curVer[i] {
			return true
		}
		if latVer[i] < curVer[i] {
			return false
		}
	}
	return false
}

func parseSemver(raw string) ([3]int, bool) {
	var out [3]int
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if s == "" {
		return out, false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, part := range parts {
		if part == "" {
			return out, false
		}
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return out, false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// Status returns the current updater status, fetching the latest GitHub release
// when refresh is true or the cache is empty/expired.
func (m *Manager) Status(ctx context.Context, refresh bool) (StatusReport, error) {
	m.maybeRefreshCache(ctx, refresh)

	m.mu.Lock()
	defer m.mu.Unlock()
	return m.buildStatusLocked(), nil
}

func (m *Manager) maybeRefreshCache(ctx context.Context, refresh bool) {
	m.checkMu.Lock()
	defer m.checkMu.Unlock()

	m.mu.Lock()
	cached := m.cached
	now := m.now()
	m.mu.Unlock()

	if !refresh && cached != nil && now.Sub(cached.fetchedAt) < m.cacheTTL {
		return
	}

	next, err := m.fetchLatestRelease(ctx)

	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.lastErr = err.Error()
		return
	}
	next.fetchedAt = m.now()
	m.cached = next
	m.lastErr = ""
}

func (m *Manager) buildStatusLocked() StatusReport {
	rep := StatusReport{
		CurrentVersion:   m.currentVersion,
		UpdaterInstalled: m.updaterInstalledLocked(),
		CheckError:       m.lastErr,
		State:            "idle",
	}
	if m.cached != nil {
		rep.LatestTag = m.cached.latestTag
		rep.ReleaseName = m.cached.releaseName
		rep.ReleaseURL = m.cached.releaseURL
		rep.PublishedAt = m.cached.publishedAt
		rep.EngineVersion = m.cached.engineVersion
		rep.GoToolchain = m.cached.goToolchain
		rep.Notes = m.cached.notes
		rep.CheckedAt = m.cached.fetchedAt.UTC().Format(time.RFC3339)
		rep.UpdateAvailable = IsNewer(m.currentVersion, m.cached.latestTag)
	}

	ds, hasStatus := m.readDaemonStatusLocked()
	if hasStatus {
		if ds.State != "" {
			rep.State = ds.State
		}
		rep.TargetTag = ds.TargetTag
		rep.PrevVersion = ds.PrevVersion
		rep.Step = ds.Step
		rep.Message = ds.Message
		rep.LogTail = ds.LogTail
		rep.UpdatedAt = ds.UpdatedAt
	}

	if req, hasReq := m.readRequestLocked(); hasReq {
		if ds.State != "running" && (!hasStatus || !statusIsNewerOrEqual(ds.UpdatedAt, req.RequestedAt)) {
			rep.State = "queued"
			rep.TargetTag = req.TargetTag
			rep.PrevVersion = m.currentVersion
			rep.Step = "queued"
			rep.Message = "Запрос на обновление поставлен в очередь systemd.path"
			rep.UpdatedAt = req.RequestedAt
		}
	}
	return rep
}

func statusIsNewerOrEqual(statusAt, reqAt string) bool {
	if statusAt == "" || reqAt == "" {
		return false
	}
	st, err1 := time.Parse(time.RFC3339, statusAt)
	rq, err2 := time.Parse(time.RFC3339, reqAt)
	if err1 != nil || err2 != nil {
		return false
	}
	return !st.Before(rq)
}

func (m *Manager) updaterInstalledLocked() bool {
	if !isRegularFile(filepath.Join(m.systemdDir, "awg3panel-updater.path"), false) {
		return false
	}
	if !isRegularFile(filepath.Join(m.systemdDir, "awg3panel-updater.service"), false) {
		return false
	}
	if !isRegularFile(filepath.Join(m.libexecDir, "updater"), true) {
		return false
	}
	return true
}

func isRegularFile(path string, requireExec bool) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	mode := info.Mode()
	if mode&os.ModeSymlink != 0 || !mode.IsRegular() {
		return false
	}
	if requireExec && mode.Perm()&0o111 == 0 {
		return false
	}
	return true
}

func readBoundedRegularJSON(path string, limit int64, dst any) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	mode := info.Mode()
	if mode&os.ModeSymlink != 0 || !mode.IsRegular() {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return false
	}
	return json.Unmarshal(data, dst) == nil
}

func (m *Manager) readDaemonStatusLocked() (daemonStatus, bool) {
	var ds daemonStatus
	if !readBoundedRegularJSON(filepath.Join(m.stateDir, statusFilename), maxStatusFileBytes, &ds) {
		return daemonStatus{}, false
	}
	switch ds.State {
	case "idle", "queued", "running", "succeeded", "failed", "":
	default:
		ds.State = "failed"
	}
	return ds, true
}

func (m *Manager) readRequestLocked() (applyRequest, bool) {
	var req applyRequest
	if !readBoundedRegularJSON(filepath.Join(m.stateDir, requestFilename), maxStatusFileBytes, &req) {
		return applyRequest{}, false
	}
	return req, true
}

// Apply validates targetTag and atomically writes update.request.json for the
// privileged systemd.path updater to pick up.
func (m *Manager) Apply(_ context.Context, targetTag, requestedBy string) (StatusReport, error) {
	if !ValidTag(targetTag) {
		return StatusReport{}, ErrInvalidTag
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.updaterInstalledLocked() {
		return StatusReport{}, ErrUpdaterNotInstalled
	}

	if err := ensureSafeDir(m.stateDir); err != nil {
		return StatusReport{}, err
	}

	reqPath := filepath.Join(m.stateDir, requestFilename)
	if info, err := os.Lstat(reqPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return StatusReport{}, errors.New("небезопасный symlink для update.request.json")
		}
		return StatusReport{}, ErrUpdateInProgress
	} else if !errors.Is(err, os.ErrNotExist) {
		return StatusReport{}, err
	}

	statusPath := filepath.Join(m.stateDir, statusFilename)
	if info, err := os.Lstat(statusPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return StatusReport{}, errors.New("небезопасный symlink для update.status.json")
	}
	if ds, ok := m.readDaemonStatusLocked(); ok && ds.State == "running" {
		return StatusReport{}, ErrUpdateInProgress
	}

	req := applyRequest{
		TargetTag:   targetTag,
		RequestedAt: m.now().UTC().Format(time.RFC3339),
		RequestedBy: strings.TrimSpace(requestedBy),
	}
	data, err := json.Marshal(req)
	if err != nil {
		return StatusReport{}, err
	}
	data = append(data, '\n')
	if err := atomicfile.Write(reqPath, data, 0o600); err != nil {
		return StatusReport{}, fmt.Errorf("запись запроса обновления: %w", err)
	}
	return m.buildStatusLocked(), nil
}

func ensureSafeDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("каталог состояния %s недоступен: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("каталог состояния %s не является обычным каталогом", dir)
	}
	return nil
}

func (m *Manager) fetchLatestRelease(ctx context.Context) (*releaseCache, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", m.apiBase, m.repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("запрос GitHub API: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "awg3-panel/"+m.currentVersion)

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("не удалось связаться с GitHub: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseJSONBytes+1))
	if err != nil {
		return nil, fmt.Errorf("чтение ответа GitHub: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API вернул HTTP %d", resp.StatusCode)
	}
	if len(body) > maxReleaseJSONBytes {
		return nil, errors.New("ответ GitHub API превышает допустимый размер")
	}

	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("разбор ответа GitHub API: %w", err)
	}
	if rel.Draft || rel.Prerelease {
		return nil, errors.New("последний релиз помечен как draft/prerelease")
	}
	if !ValidTag(rel.TagName) {
		return nil, fmt.Errorf("некорректный тег последнего релиза %q", rel.TagName)
	}

	out := &releaseCache{
		latestTag:   rel.TagName,
		releaseName: strings.TrimSpace(rel.Name),
		releaseURL:  sanitizeHTTPURL(rel.HTMLURL),
		publishedAt: strings.TrimSpace(rel.PublishedAt),
		notes:       truncateRunes(strings.TrimSpace(rel.Body), maxNotesRunes),
	}
	for _, asset := range rel.Assets {
		if asset.Name == "BUILD_INFO" && m.allowedAssetURL(asset.BrowserDownloadURL) {
			engineVer, goTool := m.fetchBuildInfo(ctx, asset.BrowserDownloadURL)
			out.engineVersion = engineVer
			out.goToolchain = goTool
			break
		}
	}
	return out, nil
}

func (m *Manager) allowedAssetURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if base, err := url.Parse(m.apiBase); err == nil && u.Scheme == base.Scheme && u.Host == base.Host {
		return true
	}
	return false
}

func sanitizeHTTPURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	return u.String()
}

func (m *Manager) fetchBuildInfo(ctx context.Context, assetURL string) (engineVersion, goToolchain string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return "", ""
	}
	req.Header.Set("User-Agent", "awg3-panel/"+m.currentVersion)

	resp, err := m.client.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBuildInfoBytes+1))
	if err != nil || len(body) > maxBuildInfoBytes {
		return "", ""
	}
	return parseBuildInfo(string(body))
}

func parseBuildInfo(raw string) (engineVersion, goToolchain string) {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, "="); ok {
			switch k {
			case "engine_version":
				engineVersion = v
			case "go_toolchain":
				goToolchain = v
			}
		}
	}
	return engineVersion, goToolchain
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}
