package issuer_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jkaotlic/awg3-panel/internal/config"
	"github.com/Jkaotlic/awg3-panel/internal/issuer"
	"github.com/Jkaotlic/awg3-panel/internal/runtime"
	"github.com/Jkaotlic/awg3-panel/internal/store"
	"github.com/Jkaotlic/awg3-panel/internal/wgconf"
)

// slashStorage строит Storage.* внутри каталога dir путями с ПРЯМЫМ слэшем.
// config.Interface.DefaultsPath вычисляет каталог состояния через path.Dir
// (см. комментарий у Interface.StateDir — путь на целевом Linux-хосте, а не
// на машине разработки), а filepath.Join на Windows даёт обратный слэш, в
// котором path.Dir не находит разделителя и тихо возвращает "." — тогда
// Service.Defaults()/SetDefaults() промахиваются мимо t.TempDir() и уходят
// писать defaults.json в текущий каталог процесса (проверено эмпирически при
// разработке задачи 5). os.* при этом одинаково успешно работает что с
// прямым, что с обратным слэшем на Windows, поэтому подмена безопасна и для
// обычных файловых операций (ReadFile/WriteFile/MkdirAll/ReadDir).
func slashStorage(dir string) config.Storage {
	base := filepath.ToSlash(dir)
	return config.Storage{
		State:         base + "/peers.json",
		Backups:       base + "/backups",
		Keys:          base + "/keys",
		ClientConfigs: base + "/clients",
	}
}

// serviceEnv — окружение задачи 5: временный каталог, Fake поверх образца
// awg3.conf и config.Interface со всеми путями внутри этого каталога.
// env.iface нужен тестам, которые заглядывают в Storage.* напрямую (задача
// 5), env.fake — задачам 7 и 13 (инъекция отказов устройства).
type serviceEnv struct {
	svc   *issuer.Service
	fake  *runtime.Fake
	iface config.Interface
}

func TestAddPersistsKeyBeforeApplyingPeer(t *testing.T) {
	e := newServiceEnv(t)
	if err := os.WriteFile(e.iface.Storage.Keys, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(e.iface.Config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Add("bootstrap-admin"); err == nil {
		t.Fatal("expected key storage failure")
	}
	after, _ := os.ReadFile(e.iface.Config)
	if !bytes.Equal(before, after) {
		t.Fatal("peer applied before private key was durable")
	}
}

type interruptedAddRunner struct{ *runtime.Fake }

func (r interruptedAddRunner) SyncConf(iface, path string) error {
	if err := r.Fake.SyncConf(iface, path); err != nil {
		return err
	}
	panic("simulated process interruption after live apply")
}

func TestAddInterruptedAfterLiveApplyRestoresPriorState(t *testing.T) {
	s, _, cfg := serviceWithRunner(t, liveConf, func(f *runtime.Fake) runtime.Runner { return interruptedAddRunner{f} })
	func() {
		defer func() {
			if recover() == nil {
				t.Error("interruption not reached")
			}
		}()
		_, _ = s.Add("bootstrap-admin")
	}()
	raw, err := os.ReadFile(cfg.Interfaces[0].Config)
	if err != nil {
		t.Fatal(err)
	}
	f := runtime.NewFake(string(raw))
	f.ConfPath = cfg.Interfaces[0].Config
	recovered := issuer.New(cfg.Interfaces[0], cfg.Listen, f)
	if _, err := recovered.List(); !errors.Is(err, issuer.ErrStateConflict) {
		t.Fatalf("pending journal was ignored: %v", err)
	}
	if err := recovered.Recover(); err != nil {
		t.Fatal(err)
	}
	baseline, err := runtime.NewFake(liveConf).ShowConf("awg3")
	if err != nil {
		t.Fatal(err)
	}
	actual, err := f.ShowConf("awg3")
	if err != nil || actual != baseline || readConf(t, cfg.Interfaces[0].Config) != liveConf {
		t.Fatal("recovery did not restore file and live peer set")
	}
	if _, err := os.Stat(filepath.Join(cfg.Interfaces[0].StateDir(), ".awg3panel.pending")); !os.IsNotExist(err) {
		t.Fatal("recovery left a journal")
	}
	if err := recovered.Recover(); err != nil {
		t.Fatal(err)
	}

	// Pre-Wave-3 legacy journal next to server config still recovers on upgrade.
	if err := os.WriteFile(cfg.Interfaces[0].Config+".awg3panel.pending", []byte(`{"KeyID":"abcdef012345"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := recovered.List(); !errors.Is(err, issuer.ErrStateConflict) {
		t.Fatalf("legacy pending journal was ignored: %v", err)
	}
	if err := recovered.Recover(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.Interfaces[0].Config + ".awg3panel.pending"); !os.IsNotExist(err) {
		t.Fatal("recovery left legacy pending journal")
	}

}

func newServiceEnv(t *testing.T) *serviceEnv {
	t.Helper()
	dir := t.TempDir()
	confPath := filepath.Join(dir, "awg3.conf")
	if err := os.WriteFile(confPath, []byte(liveConf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Interfaces[0].Config = confPath
	cfg.Interfaces[0].Storage = slashStorage(dir)
	iface := cfg.Interfaces[0]
	f := runtime.NewFake(liveConf)
	f.ConfPath = confPath
	return &serviceEnv{svc: issuer.New(iface, cfg.Listen, f), fake: f, iface: iface}
}

// bootstrapSeed — состояние, СЕМАНТИЧЕСКИ идентичное тому, что Reconcile
// произведёт для liveConf на первом чтении (те же поля store.Peer, тот же
// Version у store.State) — построено через реальные типы store.State/
// store.Peer и store.PeerID, а не руками собранной JSON-строкой, поэтому
// совпадение по полям гарантировано конструкцией, а не ручной сверкой.
// Используется в TestListDoesNotRewriteStateWhenUnchanged и
// TestListRewritesStateWhenPeerAppears (round 3 фикса ревью Task 10) как
// проверяемый пробник: сеется в компактном виде (json.Marshal, БЕЗ
// MarshalIndent и БЕЗ завершающего \n), тогда как store.Save всегда пишет
// json.MarshalIndent(..., "", "  ") плюс "\n" — форматирование на решение
// loadState "писать или нет" не влияет вообще (сравнение идёт по
// json.Marshal РАЗОБРАННОЙ структуры), поэтому компактность — это метка,
// которая либо переживёт вызов List() целиком (байт в байт), либо исчезнет
// (если Save был вызван) — независимо от mtime, гранулярности файловой
// системы и прав доступа.
func bootstrapSeed() store.State {
	return store.State{Version: 1, Peers: []store.Peer{
		{ID: store.PeerID(meKey), Name: "me", PublicKey: meKey, Address: "10.11.0.2/32", Enabled: true},
		{ID: store.PeerID(papaKey), Name: "papa", PublicKey: papaKey, Address: "10.11.0.3/32", Enabled: true},
	}}
}

func service(t *testing.T) (*issuer.Service, *runtime.Fake, *config.Config) {
	t.Helper()
	return serviceWithConf(t, liveConf)
}

// serviceWithConf — то же, что service, но с произвольным серверным конфигом:
// нужен тестам, которым важен состав конфига (пир без PresharedKey, узкая
// подсеть), а не два стандартных пира liveConf.
func serviceWithConf(t *testing.T, conf string) (*issuer.Service, *runtime.Fake, *config.Config) {
	t.Helper()
	return serviceWithRunner(t, conf, nil)
}

// serviceWithRunner — то же, но позволяет обернуть фейковое устройство своим
// Runner'ом. Нужен тестам, которым надо вклиниться в конкретный момент
// применения (например, в syncconf — когда файл конфига уже переписан, а
// устройство ещё нет).
func serviceWithRunner(t *testing.T, conf string, wrap func(*runtime.Fake) runtime.Runner) (*issuer.Service, *runtime.Fake, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	confPath := filepath.Join(dir, "awg3.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Interfaces[0].Config = confPath
	cfg.Interfaces[0].Storage = slashStorage(dir)
	f := runtime.NewFake(conf)
	f.ConfPath = confPath
	var r runtime.Runner = f
	if wrap != nil {
		r = wrap(f)
	}
	return issuer.New(cfg.Interfaces[0], cfg.Listen, r), f, cfg
}

func TestListAdoptsExistingPeers(t *testing.T) {
	s, _, _ := service(t)
	peers, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 2 {
		t.Fatalf("пиров %d, ожидалось 2", len(peers))
	}
	// Имена берутся из комментария # awg3panel: <имя> в блоке, если он есть.
	names := map[string]bool{}
	for _, p := range peers {
		names[p.Name] = true
	}
	if !names["me"] || !names["papa"] {
		t.Errorf("имена не подхвачены из комментариев: %+v", peers)
	}
}

func TestListMergesLiveStatus(t *testing.T) {
	s, _, _ := service(t)
	peers, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range peers {
		if p.LastHandshake == 0 {
			t.Errorf("пир %s: handshake не подтянулся из dump", p.Name)
		}
		if p.RxBytes == 0 {
			t.Errorf("пир %s: счётчики не подтянулись", p.Name)
		}
		if p.NeverConnected {
			t.Errorf("пир %s помечен как ни разу не подключавшийся, хотя handshake есть", p.Name)
		}
	}
}

func TestListMarksNeverConnected(t *testing.T) {
	s, f, _ := service(t)
	for k := range f.Handshakes {
		f.Handshakes[k] = 0
	}
	peers, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	// Цикл — единственное утверждение теста, поэтому пустой список означал бы
	// ноль проверок при зелёном результате (находка Important 4 финального
	// ревью). Ошибка List раньше и вовсе глоталась через `peers, _ :=`.
	if len(peers) != 2 {
		t.Fatalf("пиров %d, ожидалось 2 — иначе цикл ниже ничего не проверяет", len(peers))
	}
	for _, p := range peers {
		if !p.NeverConnected {
			t.Errorf("пир %s должен быть помечен как ни разу не подключавшийся", p.Name)
		}
	}
}

func TestListDoesNotCreateState(t *testing.T) {
	s, _, cfg := service(t)
	if _, err := s.List(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.Interfaces[0].Storage.State); !os.IsNotExist(err) {
		t.Fatalf("List создал peers.json: %v", err)
	}
}

func TestListNeverExposesFullPublicKey(t *testing.T) {
	s, _, _ := service(t)
	peers, err := s.List()
	// Это утверждение о БЕЗОПАСНОСТИ, и оно жило внутри цикла по `peers, _ :=`:
	// при ошибке List тест был зелёным, не проверив ровным счётом ничего
	// (находка Important 4 финального ревью).
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 2 {
		t.Fatalf("пиров %d, ожидалось 2 — иначе проверка утечки ключа ничего не проверяет", len(peers))
	}
	for _, p := range peers {
		if len(p.PublicKeyShort) > 12 {
			t.Errorf("в представление утёк полный публичный ключ: %q", p.PublicKeyShort)
		}
		// Префикс обязан ОСТАТЬСЯ префиксом настоящего ключа: пустая строка
		// тоже короче 12 символов, и одной проверки длины мало.
		if p.PublicKeyShort == "" {
			t.Error("PublicKeyShort пуст — пира станет невозможно опознать")
		}
	}
}

func TestServerPublicKeyDerivedFromPrivate(t *testing.T) {
	s, _, _ := service(t)
	pub, err := s.ServerPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if pub == "" {
		t.Fatal("публичный ключ сервера пуст")
	}
	// Фейк возвращает pub-<первые 8 символов приватного>.
	if pub != "pub-c2VydmVy" {
		t.Errorf("публичный ключ = %q — он должен вычисляться из приватного через awg pubkey", pub)
	}
}

// TestListenAddrReturnsConfigListen покрывает Service.ListenAddr — геттер,
// добавленный в Task 14 для CLI-мутаций: им проверяется, не занят ли адрес
// cfg.Listen кем-то другим (предположительно работающим `awg3panel serve`),
// прежде чем мутировать состояние в обход внутрипроцессного Service.mu.
func TestListenAddrReturnsConfigListen(t *testing.T) {
	s, _, cfg := service(t)
	if got := s.ListenAddr(); got != cfg.Listen {
		t.Errorf("ListenAddr() = %q, ожидался cfg.Listen = %q", got, cfg.Listen)
	}
}

func TestListSortedByAddress(t *testing.T) {
	s, _, _ := service(t)
	peers, _ := s.List()
	if peers[0].Address != "10.11.0.2/32" || peers[1].Address != "10.11.0.3/32" {
		t.Errorf("порядок не по адресу: %v, %v", peers[0].Address, peers[1].Address)
	}
}

// TestListPreservesRenameOverStaleComment покрывает случай 3 приоритета
// имён в loadState: пользователь переименовал пира через панель, а в
// awg3.conf остался старый комментарий "# awg3panel: <другое имя>". Условие
// strings.HasPrefix(p.Name, "peer-") в loadState существует ровно ради
// этого — оно не даёт устаревшему комментарию затереть имя, заданное
// пользователем.
//
// Нужен ДВОЙНОЙ вызов List(): одного недостаточно, потому что сценарий
// состоит из двух разных состояний peers.json, и оба должны быть пройдены
// через реальный код loadState, а не просто засеяны с потолка:
//  1. первый вызов — легитимное бутстрап-подхватывание: пир ещё не в
//     peers.json, имя генерируется как "peer-<id>", и ИМЕННО потому что оно
//     начинается с "peer-", комментарий конфига законно его перезаписывает
//     (это ПОЛОВИНА логики приоритета — то, что делает комментарий вообще
//     полезным);
//  2. переименование через панель — имитируется прямой правкой peers.json
//     (ровно так это сделал бы будущий Rename()-эндпоинт: правит только
//     метаданные, awg3.conf не трогает — см. Enable/Disable/Remove в плане
//     Task 11+, которые действуют по этому же принципу);
//  3. второй вызов List() — тот самый момент, где регрессия (например,
//     наивная замена HasPrefix-проверки на сравнение "имя изменилось с
//     последнего раза") откатила бы имя обратно к устаревшему комментарию.
//     Эффект виден только здесь, а не на шаге 1.
func TestListPreservesRenameOverStaleComment(t *testing.T) {
	s, _, cfg := service(t)

	// Шаг 1: бутстрап — имя "me" подхватывается из комментария, потому что
	// текущее имя ("peer-<id>") ещё сгенерированное.
	peers, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	var meID string
	for _, p := range peers {
		if p.Name == "me" {
			meID = p.ID
		}
	}
	if meID == "" {
		t.Fatalf("пир 'me' не подхвачен из комментария на первом чтении: %+v", peers)
	}

	// Шаг 2: имитация переименования через панель напрямую в peers.json.
	// Комментарий в awg3.conf ("# awg3panel: me") остаётся прежним —
	// расхождение с реальным именем создано намеренно.
	st := bootstrapSeed()
	p, ok := st.Get(meID)
	if !ok {
		t.Fatalf("пир %s не найден в peers.json после первого чтения", meID)
	}
	p.Name = "новое имя"
	if err := st.Save(cfg.Interfaces[0].Storage.State); err != nil {
		t.Fatal(err)
	}

	// Шаг 3: второе чтение не должно откатить имя к устаревшему комментарию.
	peers2, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	var gotName string
	var found bool
	for _, pv := range peers2 {
		if pv.ID == meID {
			gotName = pv.Name
			found = true
		}
	}
	if !found {
		t.Fatalf("пир %s пропал со второго чтения", meID)
	}
	if gotName != "новое имя" {
		t.Errorf("имя = %q, ожидалось «новое имя» — переименование через панель откатилось "+
			"к устаревшему комментарию конфига", gotName)
	}
}

// --- Дополнительно к брифу: закрытие дыр в покрытии, найденных при проверке
// нетривиальности каждого из трёх пунктов (см. отчёт Task 10). ---

// TestListDisabledPeerNeverConnectedStaysFalse проверяет именно то различение,
// ради которого существует NeverConnected: отключённый пир с нулевым
// handshake — не «никогда не подключался», он просто выключен. Ни один тест
// выше этого не ловит: во всех фикстурах liveConf оба пира из awg3.conf и
// поэтому Enabled == true у всех, что делает условие "p.Enabled &&" в
// service.go недостижимым для проверки. Здесь отключённый пир существует
// только в peers.json (в awg3.conf его нет — таков контракт disable, см.
// store.Reconcile), поэтому это единственный способ дать сабораж
// "убрать проверку p.Enabled" реальный шанс быть пойманным.
func TestListDisabledPeerNeverConnectedStaysFalse(t *testing.T) {
	s, _, cfg := service(t)
	st := &store.State{Version: 1, Peers: []store.Peer{{
		ID: "disabled0001", Name: "старый", PublicKey: "ZGlzYWJsZWQtcGVlci1ub3QtaW4tY29uZmY9",
		Address: "10.11.0.9/32", Enabled: false, CreatedAt: "2026-01-01T00:00:00Z",
	}}}
	if err := st.Save(cfg.Interfaces[0].Storage.State); err != nil {
		t.Fatal(err)
	}
	peers, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, p := range peers {
		if p.ID != "disabled0001" {
			continue
		}
		found = true
		if p.Enabled {
			t.Fatalf("пир должен остаться отключённым: %+v", p)
		}
		if p.NeverConnected {
			t.Errorf("отключённый пир не должен помечаться как ни разу не подключавшийся: %+v", p)
		}
	}
	if !found {
		t.Fatal("отключённый пир из peers.json не попал в список")
	}
}

// TestListDoesNotRewriteStateWhenUnchanged проверяет, что List() не пишет
// peers.json на каждый вызов: страница опрашивает List() раз в 10 секунд,
// и лишняя запись при неизменном состоянии — не порча (Save атомарен), но
// ненужный износ.
//
// Round 3 фикса ревью Task 10: раньше это проверялось через mtime
// (os.Stat(...).ModTime()) — оказалось недействительно на Linux: замер
// показал, что на файловой системе контейнера golang:1.26 две подряд
// идущих записи в один и тот же путь получают идентичный до наносекунды
// ModTime, детерминированно (5/5), то есть тест ничего не проверял в этом
// окружении. Теперь проверка идёт по содержимому файла (см. bootstrapSeed
// — компактный пробник, который переживает вызов байт в байт, если Save
// не вызывался, и не зависит ни от времени, ни от ФС, ни от прав).
func TestListDoesNotRewriteStateWhenUnchanged(t *testing.T) {
	s, _, cfg := service(t)

	seedBytes, err := json.Marshal(bootstrapSeed())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Interfaces[0].Storage.State, seedBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := s.List(); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(cfg.Interfaces[0].Storage.State)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, seedBytes) {
		t.Errorf("peers.json перезаписан без изменения состояния:\nбыло:  %s\nстало: %s", seedBytes, got)
	}
}

func TestListShowsNewPeerWithoutWritingState(t *testing.T) {
	s, f, cfg := service(t)

	seedBytes, err := json.Marshal(bootstrapSeed())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Interfaces[0].Storage.State, seedBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	newConf := liveConf + `
[Peer]
# awg3panel: third
PublicKey = ` + addKey + `
AllowedIPs = 10.11.0.4/32
`
	if err := os.WriteFile(cfg.Interfaces[0].Config, []byte(newConf), 0o600); err != nil {
		t.Fatal(err)
	}
	f.Conf = newConf

	peers, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 3 || peers[2].ID != store.PeerID(addKey) {
		t.Fatal("new peer not listed")
	}
	got, err := os.ReadFile(cfg.Interfaces[0].Storage.State)
	if err != nil || !bytes.Equal(got, seedBytes) {
		t.Fatal("List changed metadata")
	}
}

// TestListSortsNumericallyNotLexically — прямая проверка того, что
// TestListSortedByAddress выше НЕ пришпиливает: адреса 10.11.0.2/32 и
// 10.11.0.3/32 дают одинаковый порядок и при строковой, и при численной
// сортировке (совпадают по длине и позиции различающейся цифры). Добавляем
// третьего пира с адресом 10.11.0.10/32 — при строковой сортировке "10" встаёт
// перед "2", при численной 10 идёт последним. Это единственная фикстура в
// пакете, различающая два вида сортировки.
func TestListSortsNumericallyNotLexically(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "awg3.conf")
	conf := liveConf + `
[Peer]
# awg3panel: ten
PublicKey = dGVuLXB1YmxpYy1rZXktZmFrZS0wMDAwMDAwMDAwMDAwMD0=
AllowedIPs = 10.11.0.10/32
`
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Interfaces[0].Config = confPath
	cfg.Interfaces[0].Storage.State = filepath.Join(dir, "peers.json")
	cfg.Interfaces[0].Storage.Backups = filepath.Join(dir, "backups")
	cfg.Interfaces[0].Storage.ClientConfigs = filepath.Join(dir, "clients")
	f := runtime.NewFake(conf)
	f.ConfPath = confPath
	s := issuer.New(cfg.Interfaces[0], cfg.Listen, f)

	peers, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 3 {
		t.Fatalf("пиров %d, ожидалось 3", len(peers))
	}
	got := []string{peers[0].Address, peers[1].Address, peers[2].Address}
	want := []string{"10.11.0.2/32", "10.11.0.3/32", "10.11.0.10/32"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("порядок = %v, ожидалось %v (численная, а не строковая сортировка)", got, want)
			break
		}
	}
}

// --- Задача 5: клиентский .conf собирается на лету, а не читается с диска. ---

// TestConfigForRendersFromCurrentState — конфиг обязан отражать умолчания
// интерфейса НА МОМЕНТ ЗАПРОСА, а не на момент выпуска: правка defaults.json
// после Add обязана быть видна в следующем же ConfigFor. Раньше .conf
// собирался один раз при Add и застывал в clients/<slug>.conf — правка
// параметров молча делала выданные файлы негодными (см. task-5-brief.md).
func TestConfigForRendersFromCurrentState(t *testing.T) {
	env := newServiceEnv(t)
	issued, err := env.svc.Add("телефон")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	// Меняем умолчание DNS уже ПОСЛЕ выпуска.
	d := env.svc.Defaults()
	d.DNS = "10.11.0.1"
	if err := env.svc.SetDefaults(d); err != nil {
		t.Fatal(err)
	}

	_, body, err := env.svc.ConfigFor(issued.ID)
	if err != nil {
		t.Fatalf("ConfigFor: %v", err)
	}
	if !strings.Contains(body, "DNS = 10.11.0.1") {
		t.Fatalf("конфиг собран не по текущим умолчаниям:\n%s", body)
	}
	if !strings.Contains(body, "PrivateKey") {
		t.Fatal("в собранном конфиге обязан быть приватный ключ пира")
	}
}

// TestAddStoresPrivateKeyNotClientFile — источник правды для приватного
// ключа теперь keys/<id>.key, а clients/<slug>.conf больше не создаётся.
func TestAddStoresPrivateKeyNotClientFile(t *testing.T) {
	env := newServiceEnv(t)
	issued, err := env.svc.Add("телефон")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(env.iface.Storage.Keys, issued.ID+".key")); err != nil {
		t.Fatalf("приватный ключ не сохранён: %v", err)
	}
	entries, _ := os.ReadDir(env.iface.Storage.ClientConfigs)
	if len(entries) != 0 {
		t.Fatal("выданные .conf больше не сохраняются на диск")
	}
}

// TestConfigForReadsLegacyFileWithoutMigration моделирует состояние «панель версии
// 3.0»: приватный ключ пира лежит только в выданном ранее clients/<slug>.conf
// (хранилища ключей ещё не существовало), в keys/ его нет. Первый же
// ConfigFor проверяет ключ из старого файла без переноса и удаления.
func TestConfigForReadsLegacyFileWithoutMigration(t *testing.T) {
	env := newServiceEnv(t)
	issued, err := env.svc.Add("телефон")
	if err != nil {
		t.Fatal(err)
	}
	// Смоделировать состояние «панель версии 3.0»: ключ лежит только в .conf.
	priv, _ := issuer.NewKeyStore(env.iface.Storage.Keys).Get(issued.ID)
	os.MkdirAll(env.iface.Storage.ClientConfigs, 0o700)
	legacy := filepath.Join(env.iface.Storage.ClientConfigs, "telefon.conf")
	os.WriteFile(legacy, []byte("[Interface]\nPrivateKey = "+priv+"\n"), 0o600)
	os.Remove(filepath.Join(env.iface.Storage.Keys, issued.ID+".key"))

	if _, _, err := env.svc.ConfigFor(issued.ID); err != nil {
		t.Fatalf("чтение легаси-профиля: %v", err)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("export removed legacy file")
	}
	if _, err := issuer.NewKeyStore(env.iface.Storage.Keys).Get(issued.ID); !errors.Is(err, issuer.ErrNoPrivateKey) {
		t.Fatalf("export changed key storage: %v", err)
	}
}

// TestConfigForAppliesOverrideExtraOverDefaultsExtra закрывает долг задачи 3
// (см. task-5-brief.md, «Долг задачи 3»): связка Effective → ClientParams.
// Extra → RenderClientConfig протестирована по частям (задача 3), но нигде
// не собрана целиком. configFor — первое место, где цепочка реальна: сюда
// задаём extra-поле в умолчаниях интерфейса И персональный оверрайд пира с
// ДВУМЯ полями (нужны оба, иначе алфавитный порядок нечем отличить от
// случайного) и проверяем итоговый текст — оверрайд обязан ЗАМЕНИТЬ extra
// умолчаний целиком (params.go: Effective копирует карту оверрайда, а не
// сливает по ключам), а порядок печати — быть детерминированным
// (RenderClientConfig сортирует ключи через sort.Strings).
//
// Проверки идут через wgconf.Parse + Section.Get/Items, а не strings.Contains/
// Index по сырому тексту (находка самопроверки задач 8-9, task-8-9-report.md).
// PrivateKey, PresharedKey и HeaderProtectionKey в этом конфиге — случайные
// base64-строки (runtime.Fake.GenKey/GenPSK читают crypto/rand), а короткая
// алфавитно-цифровая подстрока вроде "Z9" способна случайно встретиться
// ВНУТРИ одной из них. На практике это раз в несколько сотен прогонов ложно
// ВАЛИТ тест на корректной реализации (поля Z9 в конфиге нет, но
// strings.Contains нашёл "Z9" внутри чужого PresharedKey) и симметрично
// способно ложно ПРОПУСТИТЬ регрессию, если бы Z9 в конфиге остался по-
// настоящему — совпадение по случайной подстроке ничем не отличалось бы от
// совпадения по значащей. Сравнение значения КОНКРЕТНОГО поля секции после
// разбора устраняет класс целиком: секрет соседнего поля физически не может
// подменить собой чтение другого имени ключа.
func TestConfigForAppliesOverrideExtraOverDefaultsExtra(t *testing.T) {
	env := newServiceEnv(t)
	issued, err := env.svc.Add("телефон")
	if err != nil {
		t.Fatal(err)
	}

	d := env.svc.Defaults()
	d.Extra = map[string]string{"Z9": "default-only"}
	if err := env.svc.SetDefaults(d); err != nil {
		t.Fatal(err)
	}

	st, err := store.Load(env.iface.Storage.State)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := st.Get(issued.ID)
	if !ok {
		t.Fatalf("пир %s не найден в peers.json", issued.ID)
	}
	p.Overrides = &store.Overrides{Extra: map[string]string{"I2": "<b 0x02>", "I1": "<b 0x01>"}}
	if err := st.Save(env.iface.Storage.State); err != nil {
		t.Fatal(err)
	}

	_, body, err := env.svc.ConfigFor(issued.ID)
	if err != nil {
		t.Fatalf("ConfigFor: %v", err)
	}
	c, err := wgconf.Parse(body)
	if err != nil {
		t.Fatalf("выданный клиентский конфиг не разбирается: %v", err)
	}
	if v := c.Interface.Get("Z9"); v != "" {
		t.Errorf("оверрайд обязан ЗАМЕНИТЬ extra умолчаний, а не слить с ним: поле Z9 = %q найдено в конфиге:\n%s", v, body)
	}
	if v := c.Interface.Get("I1"); v != "<b 0x01>" {
		t.Fatalf("I1 = %q, ожидалось <b 0x01> — в конфиге нет полей оверрайда пира:\n%s", v, body)
	}
	if v := c.Interface.Get("I2"); v != "<b 0x02>" {
		t.Fatalf("I2 = %q, ожидалось <b 0x02> — в конфиге нет полей оверрайда пира:\n%s", v, body)
	}
	// Порядок печати — по позиции в c.Interface.Items (порядок строк ПОСЛЕ
	// разбора), а не по смещению подстроки в сыром тексте: тот же принцип
	// «сравнивать структуру, а не текст», что и выше.
	i1, i2 := -1, -1
	for i, kv := range c.Interface.Items {
		switch kv.Key {
		case "I1":
			i1 = i
		case "I2":
			i2 = i
		}
	}
	if i1 == -1 || i2 == -1 {
		t.Fatalf("I1/I2 не найдены среди полей секции [Interface]: %+v", c.Interface.Items)
	}
	if i1 > i2 {
		t.Errorf("порядок extra-полей не детерминирован (ожидался алфавитный: I1 раньше I2): %+v", c.Interface.Items)
	}
}

// Было: TestDefaultsReturnsIndependentExtraCopy. Убран по находке ревью
// задачи 5 — тест проходил независимо от того, существует ли Service.
// cloneExtra вообще: после первого SetDefaults defaults.json уже есть на
// диске, и каждый следующий Defaults() идёт через ветку json.Unmarshal в
// store.LoadDefaults, которая и так аллоцирует новую карту при разборе.
// Единственная ветка с реальным алиасингом — «файла ещё нет, копируем
// сид» — в Service.Defaults() недостижима: сид строится из s.iface.Client.*
// (config.Client), у которого поля Extra нет вовсе, так что сид туда
// никогда не попадает непустым. Настоящий дефект жил в store.LoadDefaults
// и починен там же (internal/store/defaults.go, cloneExtra) — тест на него
// теперь в internal/store/defaults_test.go:
// TestLoadDefaultsSeedDoesNotShareExtraMap, где ветка «файла нет» реально
// достижима и различима.

// TestConfigForManuallyAddedPeerExplainsWhy — находка ревью задачи 5:
// пир с пустым Slug никогда не выпускался панелью (Add всегда его
// проставляет через st.UniqueSlug) — это пир, заведённый вручную в
// awg3.conf до установки панели. До задачи 5 configFor называл причину
// прямо: «он заведён вручную до установки панели — выпустите нового пира,
// если конфиг нужен». При переносе проверки в privateKey текст подменился
// общей формулировкой ErrNoPrivateKey — конкретная подсказка потерялась,
// хотя у владельца этой панели такие пиры на боевом сервере реально есть
// (liveConf: me и papa заведены точно так же — без Slug, без ключа в
// хранилище).
func TestConfigForManuallyAddedPeerExplainsWhy(t *testing.T) {
	env := newServiceEnv(t)
	peers, err := env.svc.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) == 0 {
		t.Fatal("фикстура сломана: в liveConf нет ни одного пира")
	}
	id := peers[0].ID

	_, _, err = env.svc.ConfigFor(id)
	if err == nil {
		t.Fatal("ожидалась ошибка: у пира из liveConf нет ни сохранённого ключа, ни Slug")
	}
	if !errors.Is(err, issuer.ErrNoPrivateKey) {
		t.Errorf("ошибка не классифицирована как ErrNoPrivateKey: %v", err)
	}
	if !strings.Contains(err.Error(), "заведён вручную") {
		t.Errorf("текст ошибки не объясняет оператору причину (пир заведён руками "+
			"до установки панели): %v", err)
	}
}

// --- Задача 8: правка пира — имя, адрес, оверрайды. ---

// issuedPublicKey читает peers.json и возвращает ТЕКУЩИЙ публичный ключ пира
// id. В отличие от issued.ID (переживает любую правку, включая ротацию),
// публичный ключ меняет Rotate (задача 9) — тестам, которые ищут блок пира в
// серверном конфиге ПОСЛЕ мутации, нужен свежий ключ из состояния, а не тот,
// что вернул Add.
func issuedPublicKey(t *testing.T, env *serviceEnv, id string) string {
	t.Helper()
	st, err := store.Load(env.iface.Storage.State)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := st.Get(id)
	if !ok {
		t.Fatalf("пир %s не найден в peers.json", id)
	}
	return p.PublicKey
}

func TestUpdateRenameKeepsServerConfigPeersIntact(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	name := "папин телефон"
	if err := env.svc.Update(issued.ID, issuer.PeerPatch{Name: &name}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	raw := readConf(t, env.iface.Config)
	if !strings.Contains(raw, "# awg3panel: папин телефон") {
		t.Fatal("имя в комментарии блока не обновилось")
	}
	c, _ := wgconf.Parse(raw)
	sec, _ := wgconf.FindPeer(c, issuedPublicKey(t, env, issued.ID))
	if sec.Get("AllowedIPs") != issued.Address {
		t.Fatal("переименование не должно трогать адрес")
	}
	// Имя файла при скачивании считается от ТЕКУЩЕГО имени.
	name2, _, err := env.svc.ConfigFor(issued.ID)
	if err != nil || !strings.HasPrefix(name2, store.Slug("папин телефон")) {
		t.Fatalf("имя файла = %q, %v", name2, err)
	}
}

func TestUpdateAddressChangesAllowedIPs(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	addr := "10.11.0.77/32"
	if err := env.svc.Update(issued.ID, issuer.PeerPatch{Address: &addr}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	c, _ := wgconf.Parse(readConf(t, env.iface.Config))
	sec, _ := wgconf.FindPeer(c, issuedPublicKey(t, env, issued.ID))
	if sec.Get("AllowedIPs") != "10.11.0.77/32" {
		t.Fatalf("AllowedIPs = %q", sec.Get("AllowedIPs"))
	}
	_, body, _ := env.svc.ConfigFor(issued.ID)
	if !strings.Contains(body, "Address = 10.11.0.77/32") {
		t.Fatal("новый адрес обязан появиться в клиентском конфиге")
	}
}

func TestUpdateAddressRejectsOccupied(t *testing.T) {
	env := newServiceEnv(t)
	a, _ := env.svc.Add("первый")
	b, _ := env.svc.Add("второй")
	before := readConf(t, env.iface.Config)
	occupied := b.Address
	err := env.svc.Update(a.ID, issuer.PeerPatch{Address: &occupied})
	if !errors.Is(err, issuer.ErrInvalidInput) {
		t.Fatalf("занятый адрес обязан быть ошибкой ввода, получено: %v", err)
	}
	if readConf(t, env.iface.Config) != before {
		t.Fatal("отказ обязан случиться ДО всякой записи в конфиг")
	}
}

// TestUpdateAddressRejectsServerOwnAddress — непокрытая до этого ветка
// checkAddressFree: адрес пира не может совпасть с адресом самого сервера
// (Address = 10.11.0.1/24 в serverConf, т.е. HostIP = 10.11.0.1). В отличие
// от TestUpdateAddressRejectsOccupied (адрес занят ДРУГИМ ПИРОМ), здесь
// адрес не занят никаким пиром вовсе — ни в peers.json, ни в живом
// конфиге, — и единственный способ поймать конфликт — явное сравнение с
// HostIP(serverAddr).
func TestUpdateAddressRejectsServerOwnAddress(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	before := readConf(t, env.iface.Config)
	serverOwn := "10.11.0.1" // HostIP от Address сервера (10.11.0.1/24, serverConf)
	err := env.svc.Update(issued.ID, issuer.PeerPatch{Address: &serverOwn})
	if !errors.Is(err, issuer.ErrInvalidInput) {
		t.Fatalf("адрес самого сервера обязан быть ошибкой ввода, получено: %v", err)
	}
	if readConf(t, env.iface.Config) != before {
		t.Fatal("отказ обязан случиться ДО всякой записи в конфиг")
	}
}

func TestUpdateOverridesDoNotTouchServerConfig(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	before := readConf(t, env.iface.Config)
	dns := "10.11.0.1"
	if err := env.svc.Update(issued.ID, issuer.PeerPatch{
		Overrides: &store.Overrides{DNS: &dns}}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if readConf(t, env.iface.Config) != before {
		t.Fatal("правка клиентских параметров не имеет отношения к серверному конфигу")
	}
	_, body, _ := env.svc.ConfigFor(issued.ID)
	if !strings.Contains(body, "DNS = 10.11.0.1") {
		t.Fatal("оверрайд не доехал до конфига")
	}
}

// TestListExposesOverrides — задача 11: форма правки пира в UI показывает
// плейсхолдером наследуемое значение и текущий персональный оверрайд поверх
// него (раздел 9 спеки). Единственный источник данных для этой формы —
// List(), и без Overrides в PeerView взять текущие значения неоткуда:
// PATCH ничего не возвращает, кроме {"status":"ok"}. Явно пустой DNS обязан
// доехать как заданный указателем на "", а не потеряться и не превратиться
// в отсутствующее поле — иначе на стороне UI неотличимо от «наследовать».
func TestListExposesOverrides(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	dns := ""
	mtu := "1280"
	if err := env.svc.Update(issued.ID, issuer.PeerPatch{
		Overrides: &store.Overrides{DNS: &dns, MTU: &mtu},
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	peers, err := env.svc.List()
	if err != nil {
		t.Fatal(err)
	}
	var got *issuer.PeerView
	for i := range peers {
		if peers[i].ID == issued.ID {
			got = &peers[i]
		}
	}
	if got == nil {
		t.Fatal("выпущенный пир не найден в списке")
	}
	if got.Overrides == nil {
		t.Fatal("Overrides не доехали до PeerView")
	}
	if got.Overrides.DNS == nil || *got.Overrides.DNS != "" {
		t.Fatal("явно пустой DNS обязан остаться заданным пустым, а не потеряться")
	}
	if got.Overrides.MTU == nil || *got.Overrides.MTU != "1280" {
		t.Fatal("MTU-оверрайд не доехал до PeerView")
	}
}

// TestListPeerWithoutOverridesHasNilOverrides — обратная сторона предыдущего
// теста: пир без единого оверрайда обязан отдавать Overrides == nil (и,
// следовательно, поле "overrides" отсутствует в JSON целиком благодаря
// omitempty), а не пустой объект. UI различает эти два случая: nil значит
// «все поля наследуются», непустой объект — «часть полей персональна».
func TestListPeerWithoutOverridesHasNilOverrides(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	peers, err := env.svc.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range peers {
		if p.ID == issued.ID && p.Overrides != nil {
			t.Fatalf("свежевыпущенный пир без оверрайдов обязан отдавать Overrides=nil, получено %+v", p.Overrides)
		}
	}
}

// TestUpdateWithEmptyOverridesObjectStaysNil — находка ревью задачи 11:
// форма правки пира в index.html пересобирает и шлёт "overrides" целиком
// при КАЖДОМ сохранении, включая случай «менял только имя» — для пира без
// персональных оверрайдов это указатель на пустую store.Overrides{}, а не
// отсутствующее поле (JSON "overrides":{}, не отсутствие ключа). Без
// нормализации Update дословно присвоил бы pp.Overrides этот непустой, но
// бессодержательный указатель, и List() после такого сохранения начал бы
// врать про наличие персональных настроек — то самое различие (nil значит
// «оверрайдов нет вовсе»), ради которого PeerView.Overrides введён.
func TestUpdateWithEmptyOverridesObjectStaysNil(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	newName := "новый-телефон"
	if err := env.svc.Update(issued.ID, issuer.PeerPatch{
		Name: &newName, Overrides: &store.Overrides{},
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	peers, err := env.svc.List()
	if err != nil {
		t.Fatal(err)
	}
	var got *issuer.PeerView
	for i := range peers {
		if peers[i].ID == issued.ID {
			got = &peers[i]
		}
	}
	if got == nil {
		t.Fatal("переименованный пир не найден в списке")
	}
	if got.Name != newName {
		t.Fatalf("имя не доехало: %q", got.Name)
	}
	if got.Overrides != nil {
		t.Fatalf("пустой объект overrides в патче обязан нормализоваться в nil, получено %+v", got.Overrides)
	}
}

// TestUpdateWithOnlyExtraOverridesIsNotNormalizedAway — граница той же
// нормализации: объект с ЕДИНСТВЕННЫМ непустым полем (Extra) несёт реальную
// информацию и обязан остаться персональным оверрайдом, а не схлопнуться в
// nil вместе с по-настоящему пустыми объектами.
func TestUpdateWithOnlyExtraOverridesIsNotNormalizedAway(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	if err := env.svc.Update(issued.ID, issuer.PeerPatch{
		Overrides: &store.Overrides{Extra: map[string]string{"I1": "<t>"}},
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	peers, err := env.svc.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range peers {
		if p.ID != issued.ID {
			continue
		}
		if p.Overrides == nil || p.Overrides.Extra["I1"] != "<t>" {
			t.Fatalf("оверрайд только с extra не должен нормализоваться в nil, получено %+v", p.Overrides)
		}
	}
}

func TestUpdateEmptyPatchIsNoop(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	callsBefore := len(env.fake.Calls)
	if err := env.svc.Update(issued.ID, issuer.PeerPatch{}); err != nil {
		t.Fatalf("пустой патч: %v", err)
	}
	for _, c := range env.fake.Calls[callsBefore:] {
		if strings.HasPrefix(c, "syncconf") {
			t.Fatal("патч без изменений не должен доходить до syncconf: бэкап и применение " +
				"ради нуля изменений — лишний риск на живом устройстве")
		}
	}
}

func TestUpdateDisabledPeerSkipsServerMutation(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	if err := env.svc.Disable(issued.ID); err != nil {
		t.Fatal(err)
	}
	before := readConf(t, env.iface.Config)
	addr := "10.11.0.55/32"
	name := "новое имя"
	if err := env.svc.Update(issued.ID, issuer.PeerPatch{Name: &name, Address: &addr}); err != nil {
		t.Fatalf("правка отключённого пира обязана работать: %v", err)
	}
	if readConf(t, env.iface.Config) != before {
		t.Fatal("у отключённого пира блока в конфиге нет — трогать конфиг не за чем")
	}
	// А после включения новый адрес обязан оказаться на сервере.
	if err := env.svc.Enable(issued.ID); err != nil {
		t.Fatal(err)
	}
	c, _ := wgconf.Parse(readConf(t, env.iface.Config))
	sec, _ := wgconf.FindPeer(c, issuedPublicKey(t, env, issued.ID))
	if sec.Get("AllowedIPs") != "10.11.0.55/32" {
		t.Fatalf("после включения AllowedIPs = %q", sec.Get("AllowedIPs"))
	}
}

// --- Задача 9: ротация ключей пира. ---

// TestRotateKeepsIDNameAddressAndReplacesKeys.
//
// Отличие от буквального текста брифа: число блоков в конфиге ДО ротации
// берётся с диска (peersBefore), а не пришпилено литералом "1" — newServiceEnv
// стартует с двумя пирами из liveConf (me, papa), поэтому после Add("телефон")
// в конфиге три блока, а не один. Проверяемое свойство ("ротация не должна
// плодить блоки") от этого не меняется: peersBefore вычисляется тем же
// wgconf.Parse из того же файла непосредственно перед вызовом Rotate.
func TestRotateKeepsIDNameAddressAndReplacesKeys(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	oldPub := issuedPublicKey(t, env, issued.ID)
	oldPriv, _ := issuer.NewKeyStore(env.iface.Storage.Keys).Get(issued.ID)
	before, _ := wgconf.Parse(readConf(t, env.iface.Config))
	peersBefore := len(before.Peers)

	rotated, err := env.svc.Rotate(issued.ID)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if rotated.ID != issued.ID {
		t.Fatal("id пира обязан пережить ротацию: он в URL, в имени файла ключа и в ссылках оператора")
	}
	if rotated.Name != issued.Name || rotated.Address != issued.Address {
		t.Fatalf("имя/адрес изменились: %+v", rotated)
	}
	newPriv, _ := issuer.NewKeyStore(env.iface.Storage.Keys).Get(issued.ID)
	if newPriv == oldPriv {
		t.Fatal("приватный ключ обязан смениться")
	}
	c, _ := wgconf.Parse(readConf(t, env.iface.Config))
	if _, ok := wgconf.FindPeer(c, oldPub); ok {
		t.Fatal("старый публичный ключ обязан исчезнуть из конфига")
	}
	if _, ok := wgconf.FindPeer(c, issuedPublicKey(t, env, issued.ID)); !ok {
		t.Fatal("новый публичный ключ обязан появиться в конфиге")
	}
	if len(c.Peers) != peersBefore {
		t.Fatalf("пиров в конфиге %d, ожидалось %d: ротация не должна плодить блоки", len(c.Peers), peersBefore)
	}
}

func TestRotateRestoresPeerWithoutPrivateKey(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("ручной")
	// Смоделировать пира, заведённого мимо панели: ключа в хранилище нет.
	os.Remove(filepath.Join(env.iface.Storage.Keys, issued.ID+".key"))
	if _, _, err := env.svc.ConfigFor(issued.ID); !errors.Is(err, issuer.ErrNoPrivateKey) {
		t.Fatalf("ожидалась ErrNoPrivateKey, получено %v", err)
	}
	if _, err := env.svc.Rotate(issued.ID); err != nil {
		t.Fatalf("Rotate обязан чинить такого пира: %v", err)
	}
	if _, _, err := env.svc.ConfigFor(issued.ID); err != nil {
		t.Fatalf("после ротации конфиг обязан выдаваться: %v", err)
	}
}

func TestRotateDisabledPeerKeepsPSKInState(t *testing.T) {
	env := newServiceEnv(t)
	issued, _ := env.svc.Add("телефон")
	env.svc.Disable(issued.ID)
	before := readConf(t, env.iface.Config)

	if _, err := env.svc.Rotate(issued.ID); err != nil {
		t.Fatalf("Rotate отключённого: %v", err)
	}
	if readConf(t, env.iface.Config) != before {
		t.Fatal("у отключённого пира блока в конфиге нет — ротация его не трогает")
	}
	st, _ := store.Load(env.iface.Storage.State)
	p, _ := st.Get(issued.ID)
	if p.PresharedKey == "" {
		t.Fatal("новый PSK отключённого пира обязан лечь в peers.json: больше ему негде жить")
	}
	if err := env.svc.Enable(issued.ID); err != nil {
		t.Fatalf("включение после ротации: %v", err)
	}
}

// TestRotateRefusesWhenStateDivergesFromServer — находка ревью (Important):
// peers.json может разойтись с сервером ТАК, что пир числится включённым
// (Enabled=true), а его блока [Peer] в конфиге уже нет. На практике это след
// прежней ротации, которая успела заменить ключ на устройстве (Apply прошёл),
// но отказала на следующем шаге (keys.Put/updatePeer) ДО того, как новый
// PublicKey попал в peers.json. Смоделировано здесь напрямую (см. описание
// сценария в брифе ревью), а не через инъекцию отказа в реальный Rotate: так
// проще и не зависит от того, на каком именно шаге случился отказ — конечное
// состояние на диске одно и то же в обоих случаях.
//
// ВАЖНО: буквальный текст находки предполагал, что повторный Rotate прочитает
// «устаревший p.PublicKey» и, не найдя его в конфиге, пропустит Apply и молча
// перезапишет ключ, вернув nil. Эмпирическая проверка (task-8-9-report.md,
// раздел «Правка после ревью: расхождение состояния в Rotate») показала иной
// механизм: peerByID вызывает loadState → store.Reconcile НА КАЖДОМ обращении,
// а Reconcile для «включён, но не в конфиге» не отказывает, а САМОЛЕЧИТ —
// молча удаляет запись и (если её публичный ключ сейчас держит НА УСТРОЙСТВЕ
// какой-то другой пир) заводит взамен новую с ДРУГИМ id. Из-за этого
// повторный Rotate на непочиненном коде падает с ErrNotFound — не с тихим
// успехом, — но цена та же: peers.json на диске уже переписан, id/slug/
// created_at пира потеряны безвозвратно ДО того, как Rotate вообще вернул
// ответ. Поэтому тест проверяет не только код ошибки, но и то, что peers.json
// НЕ ТРОНУТ вообще — это и есть настоящий инвариант, который защищает id
// пира (раздел 7.2 спеки, тот же принцип, что и в TestRotateKeepsIDName...).
func TestRotateRefusesWhenStateDivergesFromServer(t *testing.T) {
	env := newServiceEnv(t)
	issued, err := env.svc.Add("телефон")
	if err != nil {
		t.Fatal(err)
	}
	oldPub := issuedPublicKey(t, env, issued.ID)
	oldPriv, err := issuer.NewKeyStore(env.iface.Storage.Keys).Get(issued.ID)
	if err != nil {
		t.Fatal(err)
	}
	stateBefore, err := os.ReadFile(env.iface.Storage.State)
	if err != nil {
		t.Fatal(err)
	}

	// Смоделировать след прервавшейся ротации: пир по-прежнему Enabled=true в
	// peers.json (Rotate не трогает Enabled вовсе), но блока [Peer] с ЕГО
	// ключом в конфиге уже нет — как будто предыдущая попытка успела заменить
	// ключ на устройстве и тут же отказала, не записав это в метаданные.
	stripped, err := wgconf.RemovePeerByPublicKey(readConf(t, env.iface.Config), oldPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.iface.Config, []byte(stripped), 0o600); err != nil {
		t.Fatal(err)
	}
	env.fake.Conf = stripped

	_, rotateErr := env.svc.Rotate(issued.ID)
	if rotateErr == nil {
		t.Fatal("ожидалась ошибка: peers.json разошёлся с сервером (пир включён, блока в конфиге нет)")
	}
	if errors.Is(rotateErr, issuer.ErrInvalidInput) {
		t.Errorf("расхождение состояния — не вина ввода оператора, ErrInvalidInput не подходит: %v", rotateErr)
	}
	// Находка финального ревью I4: раньше эта ошибка была обёрнута в
	// ErrPostcondition, statusFor давала 500, а writeError заменяла текст на
	// «внутренняя ошибка» — оператор не видел причину вовсе. ErrStateConflict
	// — собственный класс именно для этого раннего, ДО-применения отказа
	// (в отличие от ErrPostcondition, которая означает «мутация УЖЕ применена
	// к устройству и откачена» — здесь применения не было вовсе).
	if !errors.Is(rotateErr, issuer.ErrStateConflict) {
		t.Errorf("расхождение состояния обязано быть ErrStateConflict, чтобы дойти до оператора текстом (см. statusFor): %v", rotateErr)
	}
	if errors.Is(rotateErr, issuer.ErrPostcondition) {
		t.Errorf("расхождение ДО применения — не ErrPostcondition (та означает «применено и откачено»): %v", rotateErr)
	}

	newPriv, _ := issuer.NewKeyStore(env.iface.Storage.Keys).Get(issued.ID)
	if newPriv != oldPriv {
		t.Error("ротация не должна была перезаписать приватный ключ при отказе до применения")
	}
	if readConf(t, env.iface.Config) != stripped {
		t.Error("ротация не должна была трогать серверный конфиг при отказе до применения")
	}
	// Главная проверка находки: peers.json не тронут ВООБЩЕ, а не просто
	// «PublicKey не тот». Без этой проверки store.Reconcile внутри
	// следующего же peerByID молча стёр бы id/slug/created_at пира — тем
	// самым кодом, который по заданию задачи 9 обязан их сохранять.
	stateAfter, err := os.ReadFile(env.iface.Storage.State)
	if err != nil {
		t.Fatal(err)
	}
	if string(stateAfter) != string(stateBefore) {
		t.Errorf("peers.json изменился при отказе до применения:\nбыло:  %s\nстало: %s", stateBefore, stateAfter)
	}
	st, err := store.Load(env.iface.Storage.State)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := st.Get(issued.ID)
	if !ok {
		t.Fatal("пир пропал из peers.json — id, слаг и остальные метаданные потеряны")
	}
	if p.PublicKey != oldPub {
		t.Errorf("PublicKey в метаданных изменился при отказе до применения: %q, было %q", p.PublicKey, oldPub)
	}
}

// TestDefaultsLogsIgnoredSeedOnceWhenFileAlreadyExists — находка ревью
// задачи 16 (Important): README обещал строку в лог о том, что секция
// client в config.yaml игнорируется, раз defaults.json уже существует, — а
// кода под это не было вовсе. defaults() дёргается ЛЕНИВО (Add, Rotate,
// configFor, экспортированный Defaults) на протяжении всей жизни процесса,
// а не один раз при старте, поэтому наивное log.Printf на каждый вызов
// заспамило бы журнал при обычной работе панели — лог обязан напечататься
// РОВНО один раз за жизнь Service, отсюда sync.Once на самом Service.
func TestDefaultsLogsIgnoredSeedOnceWhenFileAlreadyExists(t *testing.T) {
	svc, _, cfg := service(t)
	// defaults.json уже лежит на диске ДО первого обращения к Defaults() —
	// то самое состояние «оператор правил client: в config.yaml, но файл
	// умолчаний уже существует, и правка молча игнорируется».
	existing := store.Defaults{Endpoint: "9.9.9.9:1", AllowedIPs: "10.0.0.0/8"}
	if err := existing.Save(cfg.Interfaces[0].DefaultsPath()); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	prevOut := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(&logBuf)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})

	svc.Defaults()
	svc.Defaults()
	svc.Defaults()

	got := logBuf.String()
	if count := strings.Count(got, "игнорируется"); count != 1 {
		t.Fatalf("ожидалась ровно одна строка лога про игнорируемую секцию client, получено %d в:\n%s", count, got)
	}
}

// TestDefaultsDoesNotLogOnFirstRun — зеркальная проверка: когда
// defaults.json ещё не было и создаётся из сида впервые, секция client
// НЕ игнорируется (она и есть источник сида), и предупреждать не о чем.
func TestDefaultsDoesNotLogOnFirstRun(t *testing.T) {
	svc, _, _ := service(t)

	var logBuf bytes.Buffer
	prevOut := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(&logBuf)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})

	svc.Defaults()

	if got := logBuf.String(); strings.Contains(got, "игнорируется") {
		t.Fatalf("первый запуск (defaults.json ещё не было) не должен упоминать игнорируемый client::\n%s", got)
	}
}

// --- Задача 3 (спека 2026-08-24): сев I1 в умолчания нового интерфейса ---
//
// Спека 2026-08-25, раздел 5.5 (задача 3 этой ветки) сузила условие: I1
// сеется, только если порт интерфейса соответствует какому-то профилю
// мимикрии — структурные тесты на это лежат в
// defaults_seed_profile_internal_test.go (нужен доступ к неэкспортированному
// decodeTags из generate_test.go, а он в package issuer, не issuer_test).
// Здесь достаточно задать порт устройства заранее через f.SetDevice —
// f.Show() без него печатает нулевой порт, которому ни один профиль не
// соответствует.

// TestFirstRunSeedsI1IntoDefaultsExtra — первое обращение к Defaults()
// создаёт defaults.json из сида (config.yaml) и обязано положить туда
// сгенерированный I1, если порт интерфейса соответствует профилю мимикрии:
// поле ОДНОСТОРОННЕЕ (README amneziawg-go — "no need to specify it on both
// sides"), сервер о нём не знает, значит взять его заранее для нового
// интерфейса можно и нужно, не дожидаясь, пока оператор сам вспомнит о
// вкладке «Умолчания».
func TestFirstRunSeedsI1IntoDefaultsExtra(t *testing.T) {
	svc, f, _ := service(t)
	f.SetDevice("devpub", 443) // канонический порт QUIC — профиль есть
	d := svc.Defaults()
	i1, ok := d.Extra["I1"]
	if !ok || i1 == "" {
		t.Fatalf("умолчания нового интерфейса без I1: %+v", d.Extra)
	}
	if err := issuer.ValidateExtra(d.Extra); err != nil {
		t.Fatalf("сгенерированный I1 не проходит ValidateExtra — панель не приняла бы собственный вывод: %v", err)
	}
}

// TestExistingDefaultsJSONUntouchedByI1Seed — существующий defaults.json НЕ
// трогается севом I1 ни при каких обстоятельствах, даже если в нём Extra
// пуст или отсутствует вовсе. У работающего интерфейса умолчания меняет
// оператор, а не апгрейд панели: человек мог осознанно убрать поле, и
// дописывать его при рестарте — значит спорить с оператором его же
// инструментом. Проверка идёт по СЫРЫМ БАЙТАМ файла на диске, а не только по
// содержимому Extra: она обязана заметить любую запись, а не только
// появление ключа I1.
func TestExistingDefaultsJSONUntouchedByI1Seed(t *testing.T) {
	svc, _, cfg := service(t)
	path := cfg.Interfaces[0].DefaultsPath()
	// Extra намеренно отсутствует в сохранённом сиде — ровно тот случай,
	// который брифом назван отдельно: "даже если Extra там пуст или
	// отсутствует".
	existing := store.Defaults{Endpoint: "9.9.9.9:1", AllowedIPs: "10.0.0.0/8"}
	if err := existing.Save(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	d := svc.Defaults()

	if _, ok := d.Extra["I1"]; ok {
		t.Fatalf("уже существующий defaults.json получил I1 при обычной загрузке: %+v", d.Extra)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("существующий defaults.json изменился на диске после Defaults():\nбыло:  %s\nстало: %s",
			before, after)
	}
}

// TestExistingDefaultsJSONUntouchedByI1SeedEvenWhenPortMatchesProfile —
// дополнение к тесту выше (задача 3, спека 2026-08-25): «не трогается ни при
// каких обстоятельствах» обязано включать и тот случай, где сев БЫЛ БЫ
// возможен, будь файл новым, — порт устройства выставлен на канонический для
// QUIC (443). Если бы правка ветки "created" случайно задела ветку "файл уже
// есть", этот тест поймал бы её первым: без него порт во всех прочих тестах
// пакета либо не задан (0, профиля нет в принципе), либо не проверяется.
func TestExistingDefaultsJSONUntouchedByI1SeedEvenWhenPortMatchesProfile(t *testing.T) {
	svc, f, cfg := service(t)
	f.SetDevice("devpub", 443)
	path := cfg.Interfaces[0].DefaultsPath()
	existing := store.Defaults{Endpoint: "9.9.9.9:1", AllowedIPs: "10.0.0.0/8"}
	if err := existing.Save(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	d := svc.Defaults()

	if _, ok := d.Extra["I1"]; ok {
		t.Fatalf("уже существующий defaults.json получил I1, хотя порт 443 соответствует профилю QUIC: %+v", d.Extra)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("существующий defaults.json изменился на диске после Defaults() при подходящем порту:\nбыло:  %s\nстало: %s",
			before, after)
	}
}

// TestFirstRunReadsDefaultsWithoutI1ForUnmatchedPort — порт 51772 (боевой
// порт main/nl2) ничему не соответствует: умолчания при первом обращении всё
// равно создаются нормально (файл появляется на диске, поля сида на месте),
// просто без I1. Дополняет структурную проверку
// TestSeedI1AbsentForUnmatchedPort (defaults_seed_profile_internal_test.go)
// со стороны публичного контракта Service.Defaults().
func TestFirstRunReadsDefaultsWithoutI1ForUnmatchedPort(t *testing.T) {
	svc, f, cfg := service(t)
	f.SetDevice("devpub", 51772)
	path := cfg.Interfaces[0].DefaultsPath()

	d := svc.Defaults()

	if _, ok := d.Extra["I1"]; ok {
		t.Fatalf("порт 51772 ничему не соответствует, I1 не должен появиться: %+v", d.Extra)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("read created defaults.json: %v", err)
	}
	if d.Endpoint != cfg.Interfaces[0].Client.Endpoint {
		t.Fatalf("умолчания без I1 всё равно обязаны нести сид из config.yaml: Endpoint = %q, ожидался %q",
			d.Endpoint, cfg.Interfaces[0].Client.Endpoint)
	}
}

// --- 07.09.2026: личный I1 на каждого пира ---
//
// До этого I1 жил только в умолчаниях интерфейса: один и тот же сигнатурный
// пакет уходил всем клиентам, а «свой» появлялся лишь кнопкой в редакторе
// пира. Теперь каждый выпуск (Add, Rotate) и каждая выдача (ConfigFor/QRFor)
// получают I1 того же профиля, но с собственными случайными полями —
// детерминированно от id и публичного ключа пира, чтобы повторное скачивание
// давало тот же файл и тот же QR, а ротация ключей — новый I1.

func i1Of(t *testing.T, body string) string {
	t.Helper()
	c, err := wgconf.Parse(body)
	if err != nil {
		t.Fatalf("клиентский конфиг не разбирается: %v\n%s", err, body)
	}
	return c.Interface.Get("I1")
}

func TestAddВыдаётЛичныйI1ПоПрофилю(t *testing.T) {
	svc, f, _ := service(t)
	f.SetDevice("devpub", 443) // профиль quic — есть и сев в умолчания, и личный I1
	defaultI1 := svc.Defaults().Extra["I1"]
	a, err := svc.Add("первый")
	if err != nil {
		t.Fatal(err)
	}
	b, err := svc.Add("второй")
	if err != nil {
		t.Fatal(err)
	}
	ia, ib := i1Of(t, a.Config), i1Of(t, b.Config)
	if ia == "" || ib == "" {
		t.Fatalf("у выпущенных пиров нет I1: %q / %q", ia, ib)
	}
	if ia == ib || ia == defaultI1 {
		t.Fatalf("I1 не личный: a=%q b=%q defaults=%q", ia, ib, defaultI1)
	}
	if p, ok := issuer.DetectProfile(ia); !ok || p != issuer.MimicryQUIC {
		t.Fatalf("личный I1 не того профиля: %v %q", p, ia)
	}
	// Повторная выдача того же пира — тот же I1 (детерминизм, QR стабилен).
	_, body, err := svc.ConfigFor(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := i1Of(t, body); got != ia {
		t.Fatalf("ConfigFor дал другой I1: %q, при выпуске был %q", got, ia)
	}
	// Ротация — новые ключи, новый I1.
	r, err := svc.Rotate(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := i1Of(t, r.Config); got == ia || got == "" {
		t.Fatalf("после ротации I1 не сменился: %q", got)
	}
}

func TestЛичныйI1СледуетПрофилюУмолчанийАНеПорту(t *testing.T) {
	svc, f, _ := service(t)
	f.SetDevice("devpub", 8443) // порт без профиля — решает I1 из умолчаний
	d := svc.Defaults()
	d.Extra = map[string]string{"I1": "<b 0x000100002112a442><r 12>", "I2": "<b 0x16fefd>"}
	if err := svc.SetDefaults(d); err != nil {
		t.Fatal(err)
	}
	issued, err := svc.Add("стан")
	if err != nil {
		t.Fatal(err)
	}
	i1 := i1Of(t, issued.Config)
	if p, ok := issuer.DetectProfile(i1); !ok || p != issuer.MimicrySTUN {
		t.Fatalf("ожидался личный STUN-I1, получено %v %q", p, i1)
	}
	if i1 == d.Extra["I1"] {
		t.Fatal("I1 скопирован из умолчаний, а не выпущен лично")
	}
	c, _ := wgconf.Parse(issued.Config)
	if c.Interface.Get("I2") != "<b 0x16fefd>" {
		t.Fatalf("остальные extra-поля умолчаний потерялись: %+v", c.Interface.Items)
	}
}

func TestЛичныйI1НеПерекрываетОверрайдПира(t *testing.T) {
	svc, f, _ := service(t)
	f.SetDevice("devpub", 443)
	issued, err := svc.Add("свой")
	if err != nil {
		t.Fatal(err)
	}
	own := "<r 64>"
	if err := svc.Update(issued.ID, issuer.PeerPatch{Overrides: &store.Overrides{Extra: map[string]string{"I1": own}}}); err != nil {
		t.Fatal(err)
	}
	_, body, err := svc.ConfigFor(issued.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := i1Of(t, body); got != own {
		t.Fatalf("явный I1 пира заменён личным: %q", got)
	}
}

func TestБезПрофиляЛичныйI1НеСеется(t *testing.T) {
	svc, f, _ := service(t)
	f.SetDevice("devpub", 51772) // ни порта-профиля, ни I1 в умолчаниях
	issued, err := svc.Add("голый")
	if err != nil {
		t.Fatal(err)
	}
	if got := i1Of(t, issued.Config); got != "" {
		t.Fatalf("I1 появился без профиля: %q", got)
	}
}

// Спека 2026-10-29, раздел 4: снимок состояния перед каждой мутацией.
func stateSnapshots(t *testing.T, env *serviceEnv) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(env.iface.Storage.Backups, "state"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return entries
}

func TestServiceМутацияСоздаётСнимок(t *testing.T) {
	env := newServiceEnv(t)
	issued, err := env.svc.Add("телефон")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(stateSnapshots(t, env)); n != 1 {
		t.Fatalf("после Add ожидался 1 снимок, найдено %d", n)
	}
	if err := env.svc.Update(issued.ID, issuer.PeerPatch{
		Overrides: &store.Overrides{Extra: map[string]string{"I1": "<t>"}},
	}); err != nil {
		t.Fatal(err)
	}
	if n := len(stateSnapshots(t, env)); n != 2 {
		t.Fatalf("Update одних оверрайдов идёт мимо Applier, но снимок обязан быть: найдено %d", n)
	}
}

// Review Focus 5: чтение снимков не создаёт.
func TestServiceЧтениеНеСоздаётСнимков(t *testing.T) {
	env := newServiceEnv(t)
	issued, err := env.svc.Add("телефон")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.List(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.svc.ConfigFor(issued.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.Summary(); err != nil {
		t.Fatal(err)
	}
	if n := len(stateSnapshots(t, env)); n != 1 {
		t.Fatalf("снимок должен быть только от Add, найдено %d — чтение создаёт снимки", n)
	}
}

// Review Focus 4: отказ снимка срывает мутацию, peers.json не меняется.
func TestServiceОтказСнимкаСрываетМутацию(t *testing.T) {
	env := newServiceEnv(t)
	seed := bootstrapSeed()
	if err := seed.Save(env.iface.Storage.State); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(env.iface.Storage.State)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(env.iface.Storage.Backups, 0o700)
	if err := os.WriteFile(filepath.Join(env.iface.Storage.Backups, "state"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.Add("телефон"); err == nil {
		t.Fatal("Add прошёл, хотя снимок состояния сделать нельзя")
	}
	after, _ := os.ReadFile(env.iface.Storage.State)
	if string(before) != string(after) {
		t.Fatal("peers.json изменился, хотя мутация сорвана")
	}
}

// Финальное ревью, M1: отвергнутая или пустая операция слот ротации снимков не расходует.
func TestServiceОтказаннаяОперацияНеСоздаётСнимков(t *testing.T) {
	env := newServiceEnv(t)
	issued, err := env.svc.Add("телефон")
	if err != nil {
		t.Fatal(err)
	}
	base := len(stateSnapshots(t, env))
	_ = env.svc.Disable("нет-такого")
	_ = env.svc.Enable(issued.ID) // уже включён — идемпотентно
	_ = env.svc.Remove("нет-такого")
	_, _ = env.svc.Rotate("нет-такого")
	_ = env.svc.Update(issued.ID, issuer.PeerPatch{Overrides: &store.Overrides{Extra: map[string]string{"I1": "<c>"}}})
	_ = env.svc.Update(issued.ID, issuer.PeerPatch{}) // нечего менять
	if n := len(stateSnapshots(t, env)) - base; n != 0 {
		t.Fatalf("отвергнутые и пустые операции создали %d снимков", n)
	}
	if err := env.svc.Disable(issued.ID); err != nil {
		t.Fatal(err)
	}
	if n := len(stateSnapshots(t, env)) - base; n != 1 {
		t.Fatalf("настоящая мутация обязана снять ровно 1 снимок, найдено %d", n)
	}
}

func TestInvalidClientSeedDoesNotPersist(t *testing.T) {
	for name, invalid := range map[string]func(*config.Client){
		"partial jitter": func(c *config.Client) { c.Jc = 5 },
		"bad routes":     func(c *config.Client) { c.AllowedIPs = "bogus" },
		"bad keepalive":  func(c *config.Client) { c.PersistentKeepalive = "22-" },
		"bad DNS":        func(c *config.Client) { c.DNS = "example.com\n[Peer]" },
	} {
		t.Run(name, func(t *testing.T) {
			e := newServiceEnv(t)
			wrong := e.iface
			invalid(&wrong.Client)
			bad := issuer.New(wrong, "198.51.100.1:8081", e.fake)
			if _, err := bad.Add("bad seed"); err == nil {
				t.Fatal("invalid client seed allowed issuance")
			}
			if _, err := os.Stat(wrong.DefaultsPath()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid seed persisted: %v", err)
			}
			if _, err := e.svc.Add("fixed seed"); err != nil {
				t.Fatalf("could not issue after correcting only config.yaml: %v", err)
			}
		})
	}
}

func TestUpdateJitterPreservesOtherPeerSettings(t *testing.T) {
	s, runner, cfg := service(t)
	peer, err := s.Add("test")
	if err != nil {
		t.Fatal(err)
	}
	dns, name := "203.0.113.53", "renamed"
	extra := map[string]string{"I1": "<r 3>"}
	if err := s.Update(peer.ID, issuer.PeerPatch{
		Name: &name, Overrides: &store.Overrides{DNS: &dns, Extra: extra},
	}); err != nil {
		t.Fatal(err)
	}
	before := readConf(t, cfg.Interfaces[0].Config)
	callCount := len(runner.Calls)
	if err := s.Update(peer.ID, issuer.PeerPatch{Jitter: &issuer.Jitter{Jc: 5, Jmin: 90, Jmax: 420}}); err != nil {
		t.Fatal(err)
	}
	if got := readConf(t, cfg.Interfaces[0].Config); got != before {
		t.Fatal("updating junk parameters changed the server config")
	}
	for _, call := range runner.Calls[callCount:] {
		if strings.HasPrefix(call, "syncconf ") {
			t.Fatal("updating junk parameters synced the server")
		}
	}
	_, conf, err := s.ConfigFor(peer.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"DNS = " + dns, "I1 = <r 3>", "Jc = 5", "Jmin = 90", "Jmax = 420"} {
		if !strings.Contains(conf, field+"\n") {
			t.Errorf("export missing %q", field)
		}
	}
	for _, patch := range []issuer.PeerPatch{
		{Jitter: &issuer.Jitter{Jc: 5}},
		{Jitter: &issuer.Jitter{Jc: 5, Jmin: 90, Jmax: 420}, Overrides: &store.Overrides{}},
	} {
		if err := s.Update(peer.ID, patch); !errors.Is(err, issuer.ErrInvalidInput) {
			t.Errorf("invalid patch accepted: %v", err)
		}
	}
}

func TestUpdateJitterIfProfileRejectsChangedMimicry(t *testing.T) {
	s, _, _ := service(t)
	peer, err := s.Add("lab")
	if err != nil {
		t.Fatal(err)
	}
	match := func(profile string) error {
		if !strings.Contains(profile, "I1 = <r 3>\n") {
			return issuer.ErrStateConflict
		}
		return nil
	}
	saveI1 := func(value string) {
		t.Helper()
		if err := s.Update(peer.ID, issuer.PeerPatch{Overrides: &store.Overrides{Extra: map[string]string{"I1": value}}}); err != nil {
			t.Fatal(err)
		}
	}
	jitter := issuer.Jitter{Jc: 5, Jmin: 90, Jmax: 420}
	saveI1("<r 4>")
	_, before, err := s.ConfigFor(peer.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateJitterIfProfile(peer.ID, jitter, match); !errors.Is(err, issuer.ErrStateConflict) {
		t.Fatalf("accepted a changed profile: %v", err)
	}
	if _, after, err := s.ConfigFor(peer.ID); err != nil || before != after {
		t.Fatal("rejecting a stale candidate changed the profile")
	}
	saveI1("<r 3>")
	if err := s.UpdateJitterIfProfile(peer.ID, jitter, match); err != nil {
		t.Fatal(err)
	}
	if _, got, err := s.ConfigFor(peer.ID); err != nil || !strings.Contains(got, "Jmax = 420\n") {
		t.Fatal("accepted candidate was not persisted")
	}
}

func TestSaveMeasuredObfuscationReplacesCPSAndKeepsOtherOverrides(t *testing.T) {
	s, _, cfg := service(t)
	d := s.Defaults()
	d.Extra = map[string]string{"I2": "<r 18>", "TestField": "inherited"}
	if err := s.SetDefaults(d); err != nil {
		t.Fatal(err)
	}
	p, err := s.Add("lab")
	if err != nil {
		t.Fatal(err)
	}
	dns := "203.0.113.53"
	if err := s.Update(p.ID, issuer.PeerPatch{Overrides: &store.Overrides{DNS: &dns}}); err != nil {
		t.Fatal(err)
	}
	before := readConf(t, cfg.Interfaces[0].Config)
	jitter := issuer.Jitter{Jc: 5, Jmin: 21, Jmax: 75}
	for i, cps := range [][5]string{{"<r 12>", "", "<r 20>"}, {}} {
		if err := s.UpdateObfuscationIfProfile(p.ID, jitter, cps, func(string) error { return nil }); err != nil {
			t.Fatal(err)
		}
		_, profile, err := s.ConfigFor(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"DNS = " + dns, "TestField = inherited", "Jc = 5", "Jmax = 75"} {
			if !strings.Contains(profile, field+"\n") {
				t.Errorf("pass %d missing %q", i, field)
			}
		}
		parsed, err := wgconf.Parse(profile)
		if err != nil {
			t.Fatal(err)
		}
		for n, key := range [...]string{"I1", "I2", "I3", "I4", "I5"} {
			if got, want := parsed.Interface.Get(key), cps[n]; got != want {
				t.Errorf("pass %d I%d = %q, want %q", i, n+1, got, want)
			}
		}
	}
	if got := readConf(t, cfg.Interfaces[0].Config); got != before {
		t.Fatal("client settings modified the server configuration")
	}
}

func TestPeerMimicryStatusAndControlExport(t *testing.T) {
	e := newServiceEnv(t)
	p, err := e.svc.Add("comparison")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "[2001:db8::7]:5300"
	overrides := &store.Overrides{
		Endpoint: &endpoint,
		Extra: map[string]string{
			"i1": "<r 2><b 0x010000010000000000000000010001>",
			"I5": "<r 12>",
		},
	}
	if err := e.svc.Update(p.ID, issuer.PeerPatch{
		Overrides: overrides,
	}); err != nil {
		t.Fatal(err)
	}
	status, err := e.svc.PeerMimicryFor(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if status.Profile != issuer.MimicryDNS || status.Source != "peer" || status.EndpointPort != 5300 || status.ProfilePort != 53 || !status.PortMismatch || !status.HasCPS {
		t.Fatalf("unexpected effective status: %+v", status)
	}
	before, err := os.ReadFile(e.iface.Storage.State)
	if err != nil {
		t.Fatal(err)
	}
	_, regular, err := e.svc.ConfigFor(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	name, control, err := e.svc.ConfigWithoutCPSFor(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var expected []string
	for _, line := range strings.Split(regular, "\n") {
		if !strings.HasPrefix(line, "i1 = ") && !strings.HasPrefix(line, "I5 = ") {
			expected = append(expected, line)
		}
	}
	if strings.Join(expected, "\n") != control || !strings.HasSuffix(name, "-no-cps.conf") {
		t.Fatal("control export changed more than the CPS fields")
	}
	after, err := os.ReadFile(e.iface.Storage.State)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("control export changed peer state: %v", err)
	}
}

func TestComparisonConfigChangesOnlyOneGroupOfClientFields(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cps   [5]string
		jc    int
		want  string
		drops string
	}{
		{name: "with CPS", cps: [5]string{"<r 4>"}, jc: 4, want: "Jc = 4", drops: "I1"},
		{name: "without CPS", jc: 4, drops: "J"},
		{name: "without CPS or junk", want: "Jc = 4", drops: "J"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newServiceEnv(t)
			p, err := e.svc.Add("comparison")
			if err != nil {
				t.Fatal(err)
			}
			minSize, maxSize := 0, 0
			if tc.jc > 0 {
				minSize, maxSize = 32, 96
			}
			err = e.svc.Update(p.ID, issuer.PeerPatch{Overrides: &store.Overrides{
				CPS: &tc.cps, Jc: &tc.jc, Jmin: &minSize, Jmax: &maxSize,
			}})
			if err != nil {
				t.Fatal(err)
			}
			_, baseline, err := e.svc.ConfigFor(p.ID)
			if err != nil {
				t.Fatal(err)
			}
			name, variant, err := e.svc.ComparisonConfigFor(p.ID)
			if err != nil {
				t.Fatal(err)
			}
			without := func(config string) string {
				lines := strings.Split(config, "\n")
				kept := lines[:0]
				for _, line := range lines {
					if !strings.HasPrefix(line, tc.drops) {
						kept = append(kept, line)
					}
				}
				return strings.Join(kept, "\n")
			}
			if !strings.HasSuffix(name, "-compare.conf") || variant == baseline || without(variant) != without(baseline) {
				t.Fatal("comparison should change only the selected client fields")
			}
			if tc.want != "" && !strings.Contains(variant, tc.want) {
				t.Error("comparison lost its expected junk packets")
			}
			_, after, err := e.svc.ConfigFor(p.ID)
			if err != nil || after != baseline {
				t.Fatal("comparison altered the stored profile")
			}
		})
	}
}

func TestPeerMimicrySources(t *testing.T) {
	e := newServiceEnv(t)
	p, err := e.svc.Add("comparison")
	if err != nil {
		t.Fatal(err)
	}
	assertSource := func(source string, profile issuer.MimicryProfile, hasCPS bool) {
		t.Helper()
		status, err := e.svc.PeerMimicryFor(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if status.Profile != profile || status.Source != source || status.HasCPS != hasCPS {
			t.Fatalf("expected source %q and profile %q, got %+v", source, profile, status)
		}
	}
	assertSource("none", "", false)

	e.fake.SetDevice("", 5060)
	if err := os.Remove(e.iface.DefaultsPath()); err != nil {
		t.Fatal(err)
	}
	assertSource("port", issuer.MimicrySIP, true)
	if _, _, err := e.svc.ConfigWithoutCPSFor(p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.iface.DefaultsPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status or control export persisted defaults: %v", err)
	}

	d := e.svc.Defaults()
	if err := e.svc.SetDefaults(d); err != nil {
		t.Fatal(err)
	}
	assertSource("defaults", issuer.MimicrySIP, true)
	if err := e.svc.Update(p.ID, issuer.PeerPatch{
		Overrides: &store.Overrides{Extra: map[string]string{"I1": "<r 12>"}},
	}); err != nil {
		t.Fatal(err)
	}
	assertSource("peer", "", true)
}

func TestCustomDefaultsI1AndOverridesExtraWithoutI1ArePreservedOnCanonicalPort(t *testing.T) {
	e := newServiceEnv(t)
	e.fake.SetDevice("", 443)
	d := e.svc.Defaults()
	d.Extra = map[string]string{"I1": "<r 24>", "I2": "<r 32>"}
	if err := e.svc.SetDefaults(d); err != nil {
		t.Fatal(err)
	}
	p, err := e.svc.Add("custom")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Config, "I1 = <r 24>\n") || !strings.Contains(p.Config, "I2 = <r 32>\n") {
		t.Fatalf("custom defaults I1/I2 overwritten on port 443:\n%s", p.Config)
	}
	if err := e.svc.Update(p.ID, issuer.PeerPatch{
		Overrides: &store.Overrides{Extra: map[string]string{"I2": "<r 16>"}},
	}); err != nil {
		t.Fatal(err)
	}
	_, conf, err := e.svc.ConfigFor(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(conf, "I1 = ") || !strings.Contains(conf, "I2 = <r 16>\n") {
		t.Fatalf("Overrides.Extra without I1 injected generated I1:\n%s", conf)
	}
	// Explicit empty map must clear defaults.Extra and survive persistence.
	if err := e.svc.Update(p.ID, issuer.PeerPatch{
		Overrides: &store.Overrides{Extra: map[string]string{}},
	}); err != nil {
		t.Fatal(err)
	}
	_, cleared, err := e.svc.ConfigFor(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cleared, "I1 = ") || strings.Contains(cleared, "I2 = ") {
		t.Fatalf("empty Overrides.Extra failed to clear defaults.Extra:\n%s", cleared)
	}
}

func TestUpdateOverridesValidatesMergedJitterAndMTUAndSkipsNoop(t *testing.T) {
	e := newServiceEnv(t)
	p, err := e.svc.Add("jitter")
	if err != nil {
		t.Fatal(err)
	}
	jc5 := 5
	jmin300, jmax100 := 300, 100
	if err := e.svc.Update(p.ID, issuer.PeerPatch{
		Overrides: &store.Overrides{Jc: &jc5},
	}); !errors.Is(err, issuer.ErrInvalidInput) {
		t.Fatalf("accepted partial jitter override after merge: %v", err)
	}
	if err := e.svc.Update(p.ID, issuer.PeerPatch{
		Overrides: &store.Overrides{Jc: &jc5, Jmin: &jmin300, Jmax: &jmax100},
	}); !errors.Is(err, issuer.ErrInvalidInput) {
		t.Fatalf("accepted Jmin >= Jmax in Overrides: %v", err)
	}
	mtu := "600"
	jmin64, jmax600 := 64, 600
	if err := e.svc.Update(p.ID, issuer.PeerPatch{
		Overrides: &store.Overrides{MTU: &mtu, Jc: &jc5, Jmin: &jmin64, Jmax: &jmax600},
	}); !errors.Is(err, issuer.ErrInvalidInput) {
		t.Fatalf("accepted Jmax >= override MTU in Overrides: %v", err)
	}
	// Empty Overrides when peer has nil Overrides must be a no-op (no state backup created).
	stateBackupsDir := filepath.Join(e.iface.Storage.Backups, "state")
	beforeEntries, _ := os.ReadDir(stateBackupsDir)
	if err := e.svc.Update(p.ID, issuer.PeerPatch{Overrides: &store.Overrides{}}); err != nil {
		t.Fatal(err)
	}
	afterEntries, _ := os.ReadDir(stateBackupsDir)
	if len(afterEntries) != len(beforeEntries) {
		t.Fatalf("no-op empty Overrides created state snapshot: before=%d after=%d", len(beforeEntries), len(afterEntries))
	}
	// SetDefaults must reject Jmax >= live interface MTU (1280).
	d := e.svc.Defaults()
	d.Jc, d.Jmin, d.Jmax = 5, 64, 1280
	if err := e.svc.SetDefaults(d); !errors.Is(err, issuer.ErrInvalidInput) {
		t.Fatalf("SetDefaults accepted Jmax == live MTU 1280: %v", err)
	}
}

func TestAddFailureDoesNotBurnStateBackupOrPersistDefaults(t *testing.T) {
	e := newServiceEnv(t)
	// Remove defaults.json and force failure in Add (exhausted pool).
	_ = os.Remove(e.iface.DefaultsPath())
	badConf := strings.Replace(readConf(t, e.iface.Config), "10.11.0.1/24", "10.11.0.1/31", 1)
	if err := os.WriteFile(e.iface.Config, []byte(badConf), 0o600); err != nil {
		t.Fatal(err)
	}
	e.fake.Conf = badConf
	stateBackupsDir := filepath.Join(e.iface.Storage.Backups, "state")
	beforeEntries, _ := os.ReadDir(stateBackupsDir)
	if _, err := e.svc.Add("fail-early"); err == nil {
		t.Fatal("expected pool exhausted error")
	}
	afterEntries, _ := os.ReadDir(stateBackupsDir)
	if len(afterEntries) != len(beforeEntries) {
		t.Fatalf("rejected Add burned state backup slot: before=%d after=%d", len(beforeEntries), len(afterEntries))
	}
	if _, err := os.Stat(e.iface.DefaultsPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected Add persisted defaults.json: %v", err)
	}
}
