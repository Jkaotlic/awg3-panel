package issuer

import (
	"fmt"
	"log"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/Jkaotlic/awg3-panel/internal/runtime"
	"github.com/Jkaotlic/awg3-panel/internal/store"
	"github.com/Jkaotlic/awg3-panel/internal/wgconf"
)

// PeerView — то, что видит веб-интерфейс. Полных публичных ключей здесь
// нет: для опознания достаточно префикса, а показывать больше незачем.
//
// Overrides добавлен задачей 11: форма правки пира показывает плейсхолдером
// наследуемое из умолчаний значение и текущий персональный оверрайд поверх
// него, а PATCH ничего не возвращает, кроме {"status":"ok"} — List() здесь
// единственный источник. nil (в JSON — поле отсутствует благодаря omitempty)
// значит «оверрайдов нет вовсе», а не «оверрайды пустые»: то же самое
// различие, которое store.Overrides хранит указателями внутри себя (см. её
// комментарий), обязано пережить дорогу до браузера.
type PeerView struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	Address        string           `json:"address"`
	PublicKeyShort string           `json:"public_key_short"`
	Enabled        bool             `json:"enabled"`
	LastHandshake  int64            `json:"last_handshake"`
	RxBytes        int64            `json:"rx_bytes"`
	TxBytes        int64            `json:"tx_bytes"`
	NeverConnected bool             `json:"never_connected"`
	CreatedAt      string           `json:"created_at"`
	Overrides      *store.Overrides `json:"overrides,omitempty"`
}

// List читает состав пиров и живой статус без записи метаданных.
func (s *Service) List() ([]PeerView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	guard, err := s.beginRead()
	if err != nil {
		return nil, err
	}

	defer guard.close()
	raw, c, err := s.readConf()
	if err != nil {
		return nil, err
	}
	st, err := s.resolvedState(raw, c)
	if err != nil {
		return nil, err
	}
	dumpText, err := s.r.Show(s.iface.Interface)
	if err != nil {
		return nil, fmt.Errorf("awg show: %w", err)
	}
	dump, err := runtime.ParseDump(dumpText)
	if err != nil {
		return nil, err
	}
	live := make(map[string]runtime.DumpPeer, len(dump))
	for _, p := range dump {
		live[p.PublicKey] = p
	}

	views := make([]PeerView, 0, len(st.Peers))
	for _, p := range st.Peers {
		v := PeerView{
			ID: p.ID, Name: p.Name, Address: p.Address,
			PublicKeyShort: shortKey(p.PublicKey),
			Enabled:        p.Enabled, CreatedAt: p.CreatedAt,
			// Указатель делится тем же объектом, что лежит в st.Peers, а не
			// клонируется: ничего не мутирует Overrides НА МЕСТЕ (Update
			// переставляет указатель pp.Overrides = patch.Overrides целиком,
			// см. её комментарий), поэтому alias безопасен даже после
			// возврата List() и снятия мьютекса.
			Overrides: p.Overrides,
		}
		if d, ok := live[p.PublicKey]; ok {
			v.LastHandshake = d.LatestHandshake
			v.RxBytes, v.TxBytes = d.RxBytes, d.TxBytes
		}
		// Отключённый пир не «никогда не подключался» — он просто выключен.
		v.NeverConnected = p.Enabled && v.LastHandshake == 0
		views = append(views, v)
	}
	sort.Slice(views, func(i, j int) bool {
		return addrLess(views[i].Address, views[j].Address)
	})
	if err := guard.validate(); err != nil {
		return nil, err
	}
	return views, nil
}

// --- Мутации (Task 13). Любая из них проходит через Applier.Apply, то есть
// через полный инвариант раздела 6 спеки: снимок → бэкап → атомарная запись →
// syncconf → проверка постусловия → откат при расхождении. Обхода нет и не
// должно появиться: awg3.conf меняется только текстовой хирургией блоков
// [Peer] из wgconf, секция [Interface] копируется побайтово. ---

// Issued — результат выпуска пира.
type Issued struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Config  string `json:"config"`
	QRPNG   []byte `json:"-"`
}

// validateName приводит имя к каноническому виду и отвергает то, что нельзя
// записать в конфиг. Сообщения об ошибках НЕ повторяют само имя: оно уедет в
// лог через writeError, а лог — не место для пользовательских данных сверх
// необходимого (CLAUDE.md, п. 4; ревью Task 11).
func validateName(name string) (string, error) {
	n := strings.TrimSpace(name)
	if n == "" {
		return "", fmt.Errorf("%w: имя пира не может быть пустым", ErrInvalidInput)
	}
	if len([]rune(n)) > wgconf.PeerNameMaxLen {
		return "", fmt.Errorf("%w: имя длиннее %d символов", ErrInvalidInput, wgconf.PeerNameMaxLen)
	}
	if strings.ContainsAny(n, "\r\n") {
		return "", fmt.Errorf("%w: имя содержит перевод строки", ErrInvalidInput)
	}
	// Те же символы отвергает wgconf.PeerSpec.validate — имя уезжает в конфиг
	// комментарием, и заголовок секции внутри него был бы инъекцией. Проверка
	// продублирована здесь не ради второй линии обороны, а ради КОДА ответа:
	// отказ из wgconf случился бы уже внутри Apply и ушёл бы пользователю как
	// 500 «внутренняя ошибка», из которой невозможно понять, что не так с
	// именем. Здесь он остаётся тем, чем является, — ошибкой ввода (400).
	if strings.ContainsAny(n, "[]") {
		return "", fmt.Errorf("%w: имя содержит квадратные скобки", ErrInvalidInput)
	}
	return n, nil
}

// Add выпускает нового пира: генерирует ключи, выделяет адрес, добавляет блок
// [Peer] в серверный конфиг и возвращает готовый клиентский конфиг с QR.
//
// Порядок шагов выбран так, чтобы ВСЁ, что может отказать без последствий,
// отказывало ДО применения к живому устройству: клиентский конфиг и QR
// собираются раньше Apply, хотя нужны только после него. Иначе отказ рендера
// (неполная обфускация, противоречивая тройка джиттера) оставлял бы пира на
// сервере, а оператору возвращал ошибку — то есть расхождение между тем, что
// видит оператор, и тем, что применено. Приватный ключ сохраняется ДО Apply:
// обрыв после применения не лишает оператора возможности экспортировать профиль.
// После подтверждённого отката неиспользованный ключ удаляется; при неопределённом
// результате сохраняется для восстановления. Метаданные после обрыва восстанавливает
// Reconcile внутри List/ConfigFor/QRFor.
//
// Клиентский конфиг собирается через Effective(Defaults(), nil, ...) — тот
// же путь, которым позже пойдёт ConfigFor (у свежего пира оверрайдов ещё
// нет). Единая точка сборки — не только DRY: раньше Add печатал поля прямо
// из s.iface.Client.*, минуя Defaults() и Extra, и первый же ConfigFor после
// правки умолчаний вернул бы клиенту ДРУГОЙ конфиг, чем показанный при
// выпуске.
func (s *Service) Add(name string) (*Issued, error) {
	n, err := validateName(name)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.beginWrite()
	if err != nil {
		return nil, err
	}
	defer lock.Close()

	raw, c, err := s.readConf()
	if err != nil {
		return nil, err
	}
	st, err := s.resolvedState(raw, c)
	if err != nil {
		return nil, err
	}
	obf, err := ExtractObfuscation(c.Interface)
	if err != nil {
		return nil, err
	}
	addr, err := AllocateAddress(c.Interface.Get("Address"), usedAddresses(c, st))
	if err != nil {
		return nil, err
	}
	serverPub, err := s.serverPublicKey(c)
	if err != nil {
		return nil, err
	}
	priv, err := s.r.GenKey()
	if err != nil {
		return nil, fmt.Errorf("генерация ключа: %w", err)
	}
	pub, err := s.r.PubKey(priv)
	if err != nil {
		return nil, fmt.Errorf("вычисление публичного ключа: %w", err)
	}
	psk, err := s.r.GenPSK()
	if err != nil {
		return nil, fmt.Errorf("генерация PSK: %w", err)
	}

	d, seeded := s.readDefaultsWithOrigin(false)
	e := Effective(d, nil, c.Interface.Get("MTU"))
	s.personalizeI1(&e, nil, d, false, store.PeerID(pub), pub)
	clientConf, err := RenderClientConfig(ClientParams{
		PrivateKey: priv, Address: addr, ServerPublicKey: serverPub, PresharedKey: psk,
		Endpoint: e.Endpoint, AllowedIPs: e.AllowedIPs, Keepalive: e.Keepalive,
		DNS: e.DNS, MTU: e.MTU, Obfuscation: obf,
		Jc: e.Jc, Jmin: e.Jmin, Jmax: e.Jmax, Extra: e.Extra,
	})
	if err != nil {
		return nil, fmt.Errorf("сборка клиентского конфига: %w", err)
	}
	qr, err := QRPNG(clientConf)
	if err != nil {
		return nil, fmt.Errorf("генерация QR: %w", err)
	}
	if err := s.snapshot(); err != nil {
		return nil, err
	}

	spec := wgconf.PeerSpec{Name: n, PublicKey: pub, PresharedKey: psk, AllowedIPs: addr}
	mutate := func(text string) (string, error) { return wgconf.AppendPeer(text, spec) }
	id := store.PeerID(pub)
	slug := st.UniqueSlug(n)
	st.Upsert(store.Peer{
		ID: id, Name: n, PublicKey: pub, Address: addr, AssignedAddress: addr, Slug: slug,
		CreatedAt: time.Now().UTC().Format(time.RFC3339), Enabled: true,
	})
	if err := s.commitPeer(st, id, priv, mutate, Expect{Added: []string{pub}}); err != nil {
		return nil, err
	}
	if seeded && ValidateDefaults(d) == nil {
		if err := d.Save(s.iface.DefaultsPath()); err != nil {
			log.Printf("создание defaults.json для %s: %v", s.iface.ID, err)
		}
	}
	log.Printf("выпущен пир id=%s адрес=%s", id, addr)

	return &Issued{ID: id, Name: n, Address: addr, Config: clientConf, QRPNG: qr}, nil
}

func (s *Service) resolvePeer(id string) (string, *wgconf.Config, *store.State, store.Peer, error) {
	raw, c, err := s.readConf()
	if err != nil {
		return "", nil, nil, store.Peer{}, err
	}
	st, err := s.resolvedState(raw, c)
	if err != nil {
		return "", nil, nil, store.Peer{}, err
	}
	p, ok := st.Get(id)
	if !ok {
		return "", nil, nil, store.Peer{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return raw, c, st, *p, nil
}

func (s *Service) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.beginWrite()
	if err != nil {
		return err
	}
	defer lock.Close()

	_, _, st, p, err := s.resolvePeer(id)
	if err != nil {
		return err
	}
	// Снимок — после проверок, перед первой записью: отвергнутая операция
	// слот ротации не расходует (финальное ревью, M1).
	if err := s.snapshot(); err != nil {
		return err
	}
	var mutate func(string) (string, error)
	var exp Expect
	if p.Enabled {
		mutate = func(text string) (string, error) { return wgconf.RemovePeerByPublicKey(text, p.PublicKey) }
		exp.Removed = []string{p.PublicKey}
	}
	st.Delete(id)
	if err := s.commitPeerChange(st, id, mutate, exp, nil, func() error {
		path, err := s.keys.path(id)
		if err != nil {
			return err
		}
		return removeDurable(path)
	}); err != nil {
		return err
	}

	log.Printf("удалён пир id=%s", id)
	return nil
}

// Disable вырезает блок [Peer] из конфига, сохраняя PSK и адрес в peers.json:
// без них обратное включение выдало бы клиенту другой туннель.
func (s *Service) Disable(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.beginWrite()
	if err != nil {
		return err
	}
	defer lock.Close()

	_, c, st, p, err := s.resolvePeer(id)
	if err != nil {
		return err
	}
	if !p.Enabled {
		return nil // идемпотентно
	}
	// Снимок — после проверок, перед первой записью: отвергнутая операция
	// слот ротации не расходует (финальное ревью, M1).
	if err := s.snapshot(); err != nil {
		return err
	}
	sec, ok := wgconf.FindPeer(c, p.PublicKey)
	if !ok {
		// Защитная ветка: через loadState она недостижима — Reconcile
		// оставляет Enabled=true только пирам, найденным в конфиге, а
		// отключённые отсеиваются проверкой выше. Класс всё равно проставлен:
		// это состояние, требующее вмешательства человека, и если ветка
		// когда-нибудь оживёт, оператор должен прочитать причину, а не
		// «внутреннюю ошибку», неотличимую от случайного сбоя.
		return fmt.Errorf("%w: пир %s есть в метаданных, но не в конфиге", ErrInvalidInput, id)
	}
	psk := sec.Get("PresharedKey")
	routes := sec.AllowedIPEntries()
	if len(routes) == 0 {
		return fmt.Errorf("%w: у пира %s пустое поле AllowedIPs — отключение сделало бы его невосстановимым", ErrInvalidInput, id)
	}
	// Пир без PresharedKey отключать НЕЛЬЗЯ: сохранять в peers.json нечего, а
	// Enable собирает блок через wgconf.AppendPeer, который требует непустой
	// PresharedKey, — то есть обратно такой пир уже не вернуть, и ключевой
	// материал останется только в бэкапе awg3.conf. Пиры, заведённые вручную
	// до установки панели, бывают без PSK (на боевом сервере такой есть),
	// поэтому это рабочий сценарий, а не теория. Отказ ДО касания живого
	// устройства честнее, чем молча оборвать клиента навсегда.
	if psk == "" {
		return fmt.Errorf("%w: у пира %s нет PresharedKey в серверном конфиге — "+
			"отключение сделало бы его невосстановимым", ErrInvalidInput, id)
	}

	pp, _ := st.Get(id)
	pp.Enabled = false
	pp.PresharedKey = psk
	pp.SavedRoutes = routes
	pp.SavedEndpoint = sec.Get("Endpoint")
	pp.SavedKeepalive = sec.Get("PersistentKeepalive")
	mutate := func(text string) (string, error) { return wgconf.RemovePeerByPublicKey(text, p.PublicKey) }
	if err := s.commitPeerChange(st, id, mutate, Expect{Removed: []string{p.PublicKey}}, nil, nil); err != nil {
		return err
	}

	log.Printf("отключён пир id=%s", id)
	return nil
}

func (s *Service) Enable(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.beginWrite()
	if err != nil {
		return err
	}
	defer lock.Close()

	_, _, st, p, err := s.resolvePeer(id)
	if err != nil {
		return err
	}
	if p.Enabled {
		return nil // идемпотентно
	}
	if p.PresharedKey == "" {
		return fmt.Errorf("%w: у пира %s не сохранён PSK — восстановить подключение нельзя, "+
			"выпустите нового", ErrInvalidInput, id)
	}
	// Снимок — после проверок, перед первой записью: отвергнутая операция
	// слот ротации не расходует (финальное ревью, M1).
	if err := s.snapshot(); err != nil {
		return err
	}
	routes := savedRoutes(p)
	spec := wgconf.PeerSpec{
		Name: p.Name, PublicKey: p.PublicKey,
		PresharedKey: p.PresharedKey, AllowedIPs: strings.Join(routes, ", "),
		Endpoint: p.SavedEndpoint, PersistentKeepalive: p.SavedKeepalive,
	}
	// Проверка занятости адреса стоит ВНУТРИ замыкания, а не выше по коду:
	// сюда Apply передаёт текст, прочитанный уже под своим мьютексом и после
	// предварительной сверки с устройством, — то есть самый свежий, какой
	// вообще доступен. Пока пир отключён, его адрес зарезервирован только в
	// peers.json: блока [Peer] в конфиге нет, и занять адрес мимо панели
	// может как пир, заведённый руками, так и второй процесс (CLI против
	// демона — остаточная гонка, оставленная незакрытой сознательно).
	// Собственных рубежей против этого не было: AppendPeer ловит повтор
	// PublicKey, но не повтор AllowedIPs, а checkPostcondition выводит
	// exp.Added из-под ВСЕХ проверок пиров, — и Enable молча
	// разводил двух клиентов на одном IP (ревью финальное, I3).
	mutate := func(text string) (string, error) {
		c, err := wgconf.Parse(text)
		if err != nil {
			return "", fmt.Errorf("исходный конфиг не разбирается: %w", err)
		}
		for _, route := range routes {
			if other, taken := peerHoldingAddress(c, route); taken {
				return "", fmt.Errorf("%w: адрес %s пира %s занят другим пиром %s в серверном конфиге — "+
					"включение развело бы два клиента на одном IP; освободите адрес "+
					"или выпустите нового пира", ErrInvalidInput, route, id,
					shortKey(other.Get("PublicKey")))
			}
		}
		return wgconf.AppendPeer(text, spec)
	}
	pp, _ := st.Get(id)
	pp.Enabled = true
	pp.SavedRoutes = nil
	pp.SavedEndpoint = ""
	pp.SavedKeepalive = ""
	pp.PresharedKey = ""
	if err := s.commitPeerChange(st, id, mutate, Expect{Added: []string{p.PublicKey}, AddedRoutes: map[string][]string{p.PublicKey: routes}}, nil, nil); err != nil {
		return err
	}

	log.Printf("включён пир id=%s", id)
	return nil
}

// PeerPatch — частичная правка пира. Указатели различают «поле не прислали»
// и «поле прислали». Overrides заменяются ЦЕЛИКОМ, а не сливаются по полям:
// сброс оверрайда в наследование выражается его отсутствием в присланном
// объекте, и слияние сделало бы сброс невыразимым (раздел 8 спеки).
type PeerPatch struct {
	Name      *string          `json:"name"`
	Address   *string          `json:"address"`
	Overrides *store.Overrides `json:"overrides"`
	// Jitter changes only the three junk settings in the current overrides.
	Jitter *Jitter `json:"jitter"`
	cps    *[5]string
}

// Update правит имя, адрес и/или клиентские оверрайды уже выпущенного пира.
//
// Серверный конфиг трогается только теми полями, что в нём реально хранятся —
// имя (комментарий блока) и адрес (AllowedIPs) — и только если у пира вообще
// есть блок [Peer]: у отключённого его нет, менять там нечего, а новое имя
// или адрес уедут на сервер при следующем Enable (он строит блок из
// актуальной записи peers.json). Оверрайды в awg3.conf не попадают никогда —
// они участвуют только в сборке клиентского конфига (configFor).
//
// Патч без единого действительного изменения возвращается ДО бэкапа и
// Apply: мутация ради нуля изменений — лишний риск на живом устройстве.
func (s *Service) Update(id string, patch PeerPatch) error {
	return s.update(id, patch, nil)
}

// UpdateJitterIfProfile applies measured jitter only while the peer still has
// the profile that was measured, under the same lock as the write.
func (s *Service) UpdateJitterIfProfile(id string, jitter Jitter, check func(string) error) error {
	return s.update(id, PeerPatch{Jitter: &jitter}, check)
}

// UpdateObfuscationIfProfile saves the measured client-only settings as one peer update.
func (s *Service) UpdateObfuscationIfProfile(id string, jitter Jitter, cps [5]string, check func(string) error) error {
	return s.update(id, PeerPatch{Jitter: &jitter, cps: &cps}, check)
}

func (s *Service) update(id string, patch PeerPatch, checkProfile func(string) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.beginWrite()
	if err != nil {
		return err
	}
	defer lock.Close()

	raw, c, st, p, err := s.resolvePeer(id)
	if err != nil {
		return err
	}
	if checkProfile != nil {
		if !p.Enabled {
			return fmt.Errorf("%w: тестовый пир выключен", ErrStateConflict)
		}
		cp, err := s.clientParamsFromPeer(raw, c, p)
		if err != nil {
			return err
		}
		body, err := RenderClientConfig(cp)
		if err != nil {
			return err
		}
		if err := checkProfile(body); err != nil {
			return err
		}
	}
	newName := p.Name
	if patch.Name != nil {
		n, err := validateName(*patch.Name)
		if err != nil {
			return err
		}
		newName = n
	}
	sec, inConf := wgconf.FindPeer(c, p.PublicKey)
	var disabledRoutes []string
	newAddr := p.Address
	if patch.Address != nil {
		a, err := normalizeAddress(*patch.Address)
		if err != nil {
			return err
		}
		if !inConf {
			disabledRoutes = savedRoutes(p)
			primary, e := primaryHost(c.Interface.Get("Address"), disabledRoutes, p.AssignedAddress)
			if e != nil {
				return fmt.Errorf("%w: нет однозначного основного адреса", ErrInvalidInput)
			}
			p.Address = primary
			for i, route := range disabledRoutes {
				h, e := normalizeAddress(route)
				if e != nil {
					continue
				}
				switch {
				case h == primary:
					disabledRoutes[i] = a
				case h == a:
					return fmt.Errorf("%w: новый адрес уже есть у пира", ErrInvalidInput)
				}
			}
		}
		if p.Address == "" {
			return fmt.Errorf("%w: нет однозначного основного адреса", ErrInvalidInput)
		}
		if err := checkAddressFree(c, st, id, a); err != nil {
			return err
		}
		newAddr = a
	}
	var normalizedOverrides *store.Overrides
	if patch.Overrides != nil {
		if err := ValidateOverrides(patch.Overrides); err != nil {
			return err
		}
		normalizedOverrides = normalizeOverrides(patch.Overrides)
		d := s.readDefaults(false)
		eff := Effective(d, normalizedOverrides, c.Interface.Get("MTU"))
		if err := validateEffectiveJitter(eff.Jc, eff.Jmin, eff.Jmax, eff.MTU); err != nil {
			return err
		}
	}
	if jitter := patch.Jitter; jitter != nil {
		if patch.Overrides != nil {
			return fmt.Errorf("%w: jitter и overrides нельзя прислать вместе", ErrInvalidInput)
		}
		var overrides store.Overrides
		if p.Overrides != nil {
			overrides = *p.Overrides
		}
		mtu := c.Interface.Get("MTU")
		if overrides.MTU != nil {
			mtu = *overrides.MTU
		}
		if err := validateEffectiveJitter(jitter.Jc, jitter.Jmin, jitter.Jmax, mtu); err != nil {
			return err
		}
		overrides.Jc, overrides.Jmin, overrides.Jmax = &jitter.Jc, &jitter.Jmin, &jitter.Jmax
		if patch.cps != nil {
			if err := validateCPSOverride(patch.cps); err != nil {
				return err
			}
			overrides.CPS = patch.cps
		}
		patch.Overrides = &overrides
		normalizedOverrides = normalizeOverrides(patch.Overrides)
	}

	nameChanged := newName != p.Name
	addrChanged := newAddr != p.Address
	overridesChanged := patch.Overrides != nil && !reflect.DeepEqual(p.Overrides, normalizedOverrides)
	if !nameChanged && !addrChanged && !overridesChanged {
		return nil // нечего менять — до syncconf дело не доходит
	}
	// Снимок — после проверок, перед первой записью: отвергнутая операция
	// слот ротации не расходует (финальное ревью, M1).
	exp := Expect{}
	mutate := func(text string) (string, error) {
		if addrChanged {
			next, e := wgconf.ReplacePeerAddress(text, p.PublicKey, p.Address, newAddr)
			if e != nil {
				return "", fmt.Errorf("%w: %v", ErrInvalidInput, e)
			}
			text = next
		}
		if nameChanged {
			return wgconf.ReplacePeerIdentity(text, p.PublicKey, wgconf.PeerSpec{Name: newName, PublicKey: p.PublicKey, PresharedKey: sec.Get("PresharedKey")})
		}
		return text, nil
	}
	if inConf && addrChanged {
		preview, e := mutate(raw)
		if e != nil {
			return e
		}
		parsed, e := wgconf.Parse(preview)
		if e != nil {
			return e
		}
		target, _ := wgconf.FindPeer(parsed, p.PublicKey)
		exp.Modified = []ExpectedPeerChange{{PublicKey: p.PublicKey, AllowedIPs: strings.Join(target.AllowedIPEntries(), ","), HandshakeMayReset: true}}
	}
	if err := s.snapshot(); err != nil {
		return err
	}
	if !inConf || (!nameChanged && !addrChanged) {
		mutate = nil
	}
	pp, _ := st.Get(id)

	pp.Name = newName
	pp.Address = newAddr
	if patch.Address != nil {
		pp.AssignedAddress = newAddr
		if !inConf {
			pp.SavedRoutes = disabledRoutes
		}
	}
	if patch.Overrides != nil {
		pp.Overrides = normalizedOverrides
	}
	if err := s.commitPeerChange(st, id, mutate, exp, nil, nil); err != nil {
		return err
	}

	log.Printf("изменён пир id=%s (имя:%v адрес:%v оверрайды:%v)",
		id, nameChanged, addrChanged, patch.Overrides != nil)
	return nil
}

// normalizeOverrides возвращает nil, если o не хранит НИ ОДНОГО значимого
// поля (все указатели nil и Extra пуст) — такой объект неотличим по
// содержанию от «оверрайдов нет вовсе» и не должен занимать это место в
// peers.json (находка ревью задачи 11).
//
// index.html пересобирает и шлёт "overrides" целиком при КАЖДОМ сохранении
// формы правки пира — включая случай «менял только имя» — а пир без единого
// персонального значения даёт для этого поля пустой, но НЕ nil указатель
// (JSON "overrides":{}, не отсутствие ключа: см. комментарий у PeerPatch).
// Без этой нормализации naive `pp.Overrides = patch.Overrides` превратил бы
// nil в &store.Overrides{} на первом же сохранении ЛЮБОЙ формы, разрушив
// именно то различие, ради которого PeerView.Overrides введён.
//
// Явно пустая строка (например, DNS — указатель на "") НЕ считается пустым
// полем: она несёт собственный сигнал «наследовать нельзя, задано явно
// пусто» (раздел 5.3 спеки) и обязана остаться отличимой от отсутствия
// поля — именно поэтому проверка смотрит на nil-ность УКАЗАТЕЛЕЙ, а не на
// нулевые значения того, на что они указывают.
func normalizeOverrides(o *store.Overrides) *store.Overrides {
	if o == nil {
		return nil
	}
	if o.DNS != nil || o.AllowedIPs != nil || o.Keepalive != nil || o.MTU != nil ||
		o.Endpoint != nil || o.Jc != nil || o.Jmin != nil || o.Jmax != nil || o.CPS != nil || o.Extra != nil {
		return o
	}
	return nil
}

// Rotate выдаёт пиру новую пару ключей и новый PSK, сохраняя id, имя и адрес.
//
// id намеренно НЕ пересчитывается от нового публичного ключа: он назначается
// при выпуске и живёт дальше как исторический (раздел 7.2 спеки). Иначе
// ротация меняла бы URL пира, имя файла с приватным ключом и все ссылки,
// которые оператор успел кому-то отдать.
//
// На устройстве смена публичного ключа — это не изменение пира, а замена
// одного другим, поэтому ожидание описывается как Removed+Added.
func (s *Service) Rotate(id string) (*Issued, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.beginWrite()
	if err != nil {
		return nil, err
	}
	defer lock.Close()

	if err := s.checkRotateStateMatchesServer(id); err != nil {
		return nil, err
	}

	_, c, st, p, err := s.resolvePeer(id)
	if err != nil {
		return nil, err
	}
	// Снимок — после проверок, перед первой записью: отвергнутая операция
	// слот ротации не расходует (финальное ревью, M1).
	if _, err := normalizeAddress(p.Address); err != nil {
		return nil, fmt.Errorf("%w: нет однозначного адреса для выдачи", ErrInvalidInput)
	}
	if err := s.snapshot(); err != nil {
		return nil, err
	}
	priv, err := s.r.GenKey()
	if err != nil {
		return nil, fmt.Errorf("генерация ключа: %w", err)
	}
	pub, err := s.r.PubKey(priv)
	if err != nil {
		return nil, fmt.Errorf("вычисление публичного ключа: %w", err)
	}
	psk, err := s.r.GenPSK()
	if err != nil {
		return nil, fmt.Errorf("генерация PSK: %w", err)
	}

	// Всё, что может отказать без последствий, — до применения к устройству.
	obf, err := ExtractObfuscation(c.Interface)
	if err != nil {
		return nil, err
	}
	serverPub, err := s.serverPublicKey(c)
	if err != nil {
		return nil, err
	}
	d, seeded := s.readDefaultsWithOrigin(false)
	e := Effective(d, p.Overrides, c.Interface.Get("MTU"))
	s.personalizeI1(&e, p.Overrides, d, false, p.ID, pub)
	clientConf, err := RenderClientConfig(ClientParams{
		PrivateKey: priv, Address: p.Address, ServerPublicKey: serverPub, PresharedKey: psk,
		Endpoint: e.Endpoint, AllowedIPs: e.AllowedIPs, Keepalive: e.Keepalive,
		DNS: e.DNS, MTU: e.MTU, Obfuscation: obf,
		Jc: e.Jc, Jmin: e.Jmin, Jmax: e.Jmax, Extra: e.Extra,
	})
	if err != nil {
		return nil, fmt.Errorf("сборка клиентского конфига: %w", err)
	}
	qr, err := QRPNG(clientConf)
	if err != nil {
		return nil, fmt.Errorf("генерация QR: %w", err)
	}

	var mutate func(string) (string, error)
	var exp Expect
	if sec, found := wgconf.FindPeer(c, p.PublicKey); found {
		spec := wgconf.PeerSpec{Name: p.Name, PublicKey: pub, PresharedKey: psk}
		mutate = func(text string) (string, error) { return wgconf.ReplacePeerIdentity(text, p.PublicKey, spec) }
		exp = Expect{Added: []string{pub}, Removed: []string{p.PublicKey}, AddedRoutes: map[string][]string{pub: sec.AllowedIPEntries()}}
	}
	previous, _ := st.Get(id)
	previous.PublicKey = pub
	if !p.Enabled {
		previous.PresharedKey = psk
	}
	if err := s.commitPeer(st, id, priv, mutate, exp); err != nil {
		return nil, err
	}
	if seeded && ValidateDefaults(d) == nil {
		if err := d.Save(s.iface.DefaultsPath()); err != nil {
			log.Printf("создание defaults.json для %s: %v", s.iface.ID, err)
		}
	}

	log.Printf("ротация ключей пира id=%s", id)
	return &Issued{ID: id, Name: p.Name, Address: p.Address, Config: clientConf, QRPNG: qr}, nil
}

// checkRotateStateMatchesServer обнаруживает расхождение peers.json с
// серверным конфигом ДО обычного peerByID — тот вызывает loadState →
// store.Reconcile на КАЖДОМ обращении, а для пира, который ЧИСЛИТСЯ
// включённым (Enabled=true), но не найден в текущем конфиге, Reconcile
// действует не отказом, а «самолечением»: молча УДАЛЯЕТ такую запись из
// peers.json (см. её собственный комментарий — «нет в конфиге, включён →
// удалить, убран из конфига мимо панели») и, если конфиг сейчас содержит
// пира на том же адресе, заводит взамен новую запись с ДРУГИМ id, посчитанным
// от текущего публичного ключа устройства.
//
// Это осмысленный компромисс, когда пира ДЕЙСТВИТЕЛЬНО убрали руками мимо
// панели, — но губительный ровно тогда, когда причина расхождения другая:
// прошлая ротация успела заменить ключ пира на устройстве (Apply прошёл), а
// следующий шаг (keys.Put/updatePeer) отказал ДО того, как новый PublicKey
// попал в peers.json. Тогда peers.json ещё хранит СТАРЫЙ ключ, конфиг — уже
// НОВЫЙ, и первый же вызов ЛЮБОГО метода, идущего через peerByID (не только
// повторная ротация — так же сработали бы List, ConfigFor, Enable, Disable,
// Update), молча стирает id/slug/created_at/оверрайды этого пира и подменяет
// его фантомной записью — то есть гарантия задачи 9 «id переживает ротацию»
// нарушается тем же кодом, который её обеспечивает.
//
// Проверено эмпирически (находка ревью задач 8-9, раздел «Правка после
// ревью: расхождение состояния в Rotate», task-8-9-report.md): буквальное
// описание симптома находки («повторный Rotate трактует inConf==false как
// «отключён» и молча пишет третий ключ, возвращая nil») в реальности не
// воспроизводится — Reconcile успевает стереть улику раньше, чем тело Rotate
// до неё доберётся, и повторный вызов падает на peerByID с ErrNotFound.
// Настоящая потеря происходит МОЛЧА, на файле, ещё до этого возврата.
// Поэтому проверка здесь читает peers.json НАПРЯМУЮ через store.Load, минуя
// loadState/Reconcile целиком, — самолечению просто нечего лечить, если оно
// не вызывается.
//
// Класс ошибки — ErrStateConflict, не ErrPostcondition (находка финального
// ревью, I4): см. комментарий у ErrStateConflict. Текст НЕ советует «откройте
// список пиров, чтобы согласовать состояние» — этот совет и есть
// разрушительное действие: список опрашивается вебом каждые 10 секунд, а
// один List() на расходящемся состоянии — это и есть то самое самолечение
// Reconcile, описанное выше в комментарии к функции, — оно выбрасывает
// запись и заводит новую с другим id, теряя id, slug, дату выпуска и
// персональные оверрайды пира. Структурная починка (согласование, не
// выбрасывающее запись) в этой версии не сделана — текст честно предупреждает
// о цене автоматического согласования вместо того, чтобы советовать вызвать
// его вручную.
func (s *Service) checkRotateStateMatchesServer(id string) error {
	_, c, err := s.readConf()
	if err != nil {
		return err
	}
	st, err := store.Load(s.iface.Storage.State)
	if err != nil {
		return nil // peerByID прочитает то же самое и вернёт содержательную ошибку сам
	}
	p, ok := st.Get(id)
	if !ok || !p.Enabled {
		return nil // нет записи или пир легитимно отключён — блока и не должно быть
	}
	if _, inConf := wgconf.FindPeer(c, p.PublicKey); inConf {
		return nil
	}
	return fmt.Errorf("%w: пир %s числится включённым в peers.json, но его блока нет в серверном "+
		"конфиге — состояние разошлось с сервером (похоже, предыдущая ротация заменила ключ на "+
		"устройстве, но не успела записать его в peers.json); ротация не выполнена, чтобы не "+
		"потерять метаданные пира; состояние согласуется автоматически при следующем обновлении "+
		"списка пиров, но пир при этом потеряет id, дату выпуска и персональные оверрайды",
		ErrStateConflict, id)
}
