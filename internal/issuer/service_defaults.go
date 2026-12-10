package issuer

import (
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"maps"

	"github.com/Jkaotlic/awg3-panel/internal/runtime"
	"github.com/Jkaotlic/awg3-panel/internal/store"
)

// Defaults читает умолчания интерфейса, при первом обращении создавая файл
// из секции client конфига. Ошибка чтения не роняет путь выдачи: она
// логируется, и панель работает на сиде — иначе один битый JSON лишил бы
// оператора доступа ко всем конфигам разом.
//
// Карта Extra в возвращаемом значении клонируется (cloneExtra) вторым
// рубежом защиты, а не потому что достижимый сегодня баг живёт здесь: сам
// алиасинг устранён в store.LoadDefaults (её ветка «файла ещё нет» —
// единственная, где он в принципе возможен, — теперь тоже клонирует, см.
// internal/store/defaults.go). Здесь seed вдобавок никогда не несёт
// непустую Extra: у config.Client, из которого он строится, такого поля
// нет вовсе. Клон оставлен на будущее — если LoadDefaults когда-нибудь
// перестанет копировать защитно (например, оптимизация переиспользует
// карту), эта строка не даст регрессии дотянуться до вызывающего кода
// (находка ревью «Долг задачи 2», task-5-report.md: раздел «Правки после
// ревью»).
//
// Берёт s.mu — отложенная находка ревью задачи 5: метод экспортирован, но
// до задачи 10 не брал мьютекс сам, и это было безопасно только потому, что
// ВСЕ тогдашние вызывающие (Add, Rotate, configFor) уже держали s.mu сами.
// GET /api/ifaces/{iface}/defaults (задача 10, web.handleGetDefaults) —
// первый вызывающий СНАРУЖИ пакета issuer, который s.mu подержать не может
// (поле не экспортировано), и его bootstrap-запись — создание defaults.json
// из сида при первом обращении, ниже — гонялась бы с одновременным
// SetDefaults: конкурентный PUT успевает сохранить присланные оператором
// умолчания, а GET, всё ещё выполняющий ветку created, следом перезаписывает
// их сидом из config.yaml поверх. Захват мьютекса здесь закрывает именно
// это окно. Выбор варианта — не «отдельный публичный метод», а именно лок в
// самом Defaults: два экспортируемых имени с разной семантикой блокировки
// («быстрый» и «безопасный Defaults») выглядели бы как случайность вызова
// не того метода, а не как осознанный контракт.
func (s *Service) Defaults() store.Defaults {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.iface.Config != "" || s.iface.Storage.State != "" {
		if guard, err := s.beginRead(); err == nil {
			defer guard.close()
		}
	}
	return s.readDefaults(false)
}

// defaults — тело Defaults БЕЗ захвата мьютекса. sync.Mutex не реентрантен:
// вызывать эту версию можно только из кода, который s.mu уже держит сам
// (Add, Rotate, configFor — все трое сериализованы через s.mu.Lock() в
// начале своего тела). Второй Lock изнутри этих методов, если бы они звали
// экспортированный Defaults(), — гарантированный deadlock, а не гонка.
func (s *Service) defaults() store.Defaults { return s.readDefaults(true) }

func (s *Service) readDefaults(persist bool) store.Defaults {
	d, _ := s.readDefaultsWithOrigin(persist)
	return d
}

// readDefaultsWithOrigin reports whether the settings came from the seed.
func (s *Service) readDefaultsWithOrigin(persist bool) (store.Defaults, bool) {
	seed := store.Defaults{
		Endpoint: s.iface.Client.Endpoint, AllowedIPs: s.iface.Client.AllowedIPs,
		Keepalive: s.iface.Client.PersistentKeepalive, DNS: s.iface.Client.DNS,
		Jc: s.iface.Client.Jc, Jmin: s.iface.Client.Jmin, Jmax: s.iface.Client.Jmax,
	}
	d, created, err := store.LoadDefaults(s.iface.DefaultsPath(), seed)
	if err != nil {
		log.Printf("умолчания интерфейса %s: %v — работаю на значениях из config.yaml", s.iface.ID, err)
		seed.Version = store.DefaultsVersion
		return seed, false
	}
	if created {
		// Existing defaults are authoritative. A rejected seed stays in
		// config.yaml so correcting it is enough to retry issuance.
		if err := ValidateDefaults(*d); err != nil {
			if persist {
				log.Printf("умолчания интерфейса %s из config.yaml не сохранены: %v", s.iface.ID, err)
			}
			return *d, false
		}
		// I1 сеется ТОЛЬКО здесь, в ветке "файла ещё не было": defaults.json,
		// уже существующий на диске, ниже (ветка else) не трогается ни на одно
		// поле — умолчания работающего интерфейса меняет оператор, а не
		// апгрейд панели (CLAUDE.md, раздел «Боевая эксплуатация»). Поле
		// ОДНОСТОРОННЕЕ (README amneziawg-go — "no need to specify it on both
		// sides"), сервер о нём не знает, поэтому взять его заранее для
		// нового интерфейса можно без риска расхождения с сервером.
		//
		// С задачи 3 (спека 2026-08-25, раздел 5.5) пакет — не безусловный
		// DNS, а профиль, выведенный из ПОРТА интерфейса: сигнатурный пакет
		// имитирует конкретный протокол, и имитация без согласованного порта
		// не просто бесполезна, а вредна (DNS-пакет на udp/52441 не прячет
		// туннель, а выделяет его). Если профиль по порту не выводится —
		// I1 не сеется вовсе, что не хуже поведения панели до этой задачи.
		if i1, reason := s.mimicrySeedFor(rand.Reader); reason == "" {
			if d.Extra == nil {
				d.Extra = map[string]string{}
			}
			d.Extra["I1"] = i1
		} else {
			log.Printf("умолчания нового интерфейса %s: I1 не посеян — %s", s.iface.ID, reason)
		}
		if persist {
			if err := d.Save(s.iface.DefaultsPath()); err != nil {
				log.Printf("создание defaults.json для %s: %v", s.iface.ID, err)
			}
		}
	} else {
		// Файл уже существовал ДО этого вызова — секция client интерфейса в
		// config.yaml была сидом только при первом запуске и с этого момента
		// молча игнорируется. Печатаем это разово, а не на каждый вызов
		// defaults() — см. комментарий у поля Service.defaultsLoggedOnce.
		s.defaultsLoggedOnce.Do(func() {
			log.Printf("интерфейс %s: умолчания клиента читаются из %s — секция client в "+
				"config.yaml учтена только как сид при первом запуске и теперь игнорируется",
				s.iface.ID, s.iface.DefaultsPath())
		})
	}
	out := *d
	out.Extra = maps.Clone(d.Extra)
	return out, created
}

// mimicrySeedFor решает, каким профилем мимикрии засеять I1 нового
// интерфейса (спека 2026-08-25, раздел 5.5), и генерирует пакет источником
// rnd. Пустая reason означает успех — i1 тогда несёт готовый пакет; непустая
// reason объясняет, почему сеять нечего, и в этом случае i1 всегда "".
//
// Порт читается ТЕМ ЖЕ способом, каким его берёт сводка (Summary,
// summary.go): awg show <iface> dump → runtime.ParseDumpDevice. Значит,
// интерфейс обязан быть поднят на момент первого создания defaults.json —
// если это ещё не так (панель стартовала раньше туннеля) или устройство
// недоступно по любой другой причине, узнать порт неоткуда, и метод ведёт
// себя ровно так же, как при «профиля для порта нет»: посеять сигнатурный
// пакет наугад хуже, чем не посеять вовсе, а осиротевший I1 оператор досеет
// кнопкой из консоли, когда порт станет известен.
func (s *Service) mimicrySeedFor(rnd io.Reader) (i1, reason string) {
	// s.r нарочно не проверяется на nil: единственный конструктор,
	// собирающий боевой Service (New, internal/issuer/registry.go), всегда
	// передаёт настоящий Runner — nil здесь означал бы баг в вызывающем
	// коде, а не эксплуатационный случай, который стоит различать отдельной
	// веткой и отдельным текстом в логе. Отсутствующий Runner паникует на
	// s.r.Show ниже так же, как паникует любой другой из полутора десятков
	// вызовов s.r.* в пакете (summary.go, apply.go, mutate.go) — их
	// симметрия важнее, чем избирательная защита одного вызывающего.
	dumpText, err := s.r.Show(s.iface.Interface)
	if err != nil {
		return "", fmt.Sprintf(
			"не удалось прочитать порт интерфейса (awg show: %v) — поднимите интерфейс и досейте I1 кнопкой в консоли",
			err)
	}
	dev, err := runtime.ParseDumpDevice(dumpText)
	if err != nil {
		return "", fmt.Sprintf(
			"не удалось прочитать порт интерфейса (%v) — поднимите интерфейс и досейте I1 кнопкой в консоли",
			err)
	}
	profile, ok := ProfileForPort(dev.ListenPort)
	if !ok {
		// Оборот "выбрав профиль вручную" убирался в c6f8a36 (ревью этой же
		// ветки): на тот момент выбора профиля в веб-слое не было вовсе, и
		// подсказка обещала бы то, чего кнопка не умела. Задача 5 добавила
		// селектор профиля рядом с обеими кнопками "Сгенерировать I1"
		// (вкладка «Умолчания» и модалка правки пира, index.html) — выбор
		// появился, и обещание снова верно. Не удалять эту фразу второй раз
		// без того, чтобы сперва проверить, что селектор всё ещё существует.
		return "", fmt.Sprintf(
			"порт %d не соответствует ни одному профилю мимикрии — при необходимости досейте I1 кнопкой в консоли, выбрав профиль вручную",
			dev.ListenPort)
	}
	packet, err := GenerateSignatureFor(rnd, profile)
	if err != nil {
		return "", fmt.Sprintf(
			"генератор профиля %s: %v — повторите кнопкой в консоли",
			profile, err)
	}
	return packet, ""
}

// (задача 3). Берёт s.mu не ради защиты собственного состояния Service (его
// здесь нет — умолчания живут только на диске), а чтобы конкурентная запись
// не гонялась сама с собой за одним и тем же defaults.json.
func (s *Service) SetDefaults(d store.Defaults) error {
	if err := ValidateDefaults(d); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.iface.Config != "" {
		if _, c, err := s.readConf(); err == nil {
			if err := validateJunkMTU(d.Jmax, c.Interface.Get("MTU")); err != nil {
				return err
			}
		}
	}
	lock, err := s.beginWrite()
	if err != nil {
		return err
	}
	defer lock.Close()

	if err := s.snapshot(); err != nil {
		return err
	}
	return d.Save(s.iface.DefaultsPath())
}
