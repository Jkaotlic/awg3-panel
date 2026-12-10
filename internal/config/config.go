// Package config загружает и валидирует config.yaml панели.
//
// Валидация намеренно строгая: запуск с невалидным конфигом — отказ старта
// с внятной ошибкой, а не тихая работа на умолчаниях (раздел 11 спеки).
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

type Config struct {
	Listen     string      `yaml:"listen"`
	Auth       Auth        `yaml:"auth"`
	Interfaces []Interface `yaml:"interfaces"`

	// Легаси-форма одиночного интерфейса. Разбирается только затем, чтобы
	// свернуться в Interfaces (см. migrateLegacy); после Load всегда nil.
	// Поля объявлены здесь, а не игнорируются, потому что dec.KnownFields(true)
	// иначе отверг бы существующий рабочий config.yaml на боевом хосте.
	LegacyAWG     *AWG     `yaml:"awg"`
	LegacyClient  *Client  `yaml:"client"`
	LegacyStorage *Storage `yaml:"storage"`

	// Path — файл, из которого конфиг загружен (заполняется Load). НЕ часть
	// содержимого config.yaml: тег yaml:"-" исключает поле из разбора и
	// маршалинга. Нужен исполнителю заявок iface.Apply, который правит
	// именно ЭТОТ файл, — без Path пришлось бы зашивать путь по умолчанию
	// (/etc/awg3panel/config.yaml) и молча резать заявку с флагом -config на
	// другой файл (задача 8, спека 2026-08-25, раздел 10).
	Path string `yaml:"-"`
}

type Auth struct {
	User   string `yaml:"user"`
	Bcrypt string `yaml:"bcrypt"`
}

// AWG — легаси-секция awg: одноинтерфейсного конфига. Живёт только как тип
// поля Config.LegacyAWG; новый формат описывает то же самое через Interface.
type AWG struct {
	Interface string `yaml:"interface"`
	Config    string `yaml:"config"`
	BinDir    string `yaml:"bin_dir"`
}

// Interface — один управляемый интерфейс AWG со всем, что к нему относится.
// Самодостаточен намеренно: два интерфейса не делят ни файла, ни каталога,
// иначе Reconcile одного вычищал бы пиров другого (раздел 5.1 спеки).
type Interface struct {
	ID            string  `yaml:"id"`
	Title         string  `yaml:"title"`
	Interface     string  `yaml:"interface"`
	Config        string  `yaml:"config"`
	BinDir        string  `yaml:"bin_dir"`
	InterfaceEdit bool    `yaml:"interface_edit"`
	Client        Client  `yaml:"client"`
	Storage       Storage `yaml:"storage"`
}

type Client struct {
	Endpoint            string `yaml:"endpoint"`
	AllowedIPs          string `yaml:"allowed_ips"`
	PersistentKeepalive string `yaml:"persistent_keepalive"`
	DNS                 string `yaml:"dns"`
	Jc                  int    `yaml:"jc"`
	Jmin                int    `yaml:"jmin"`
	Jmax                int    `yaml:"jmax"`
}

type Storage struct {
	State   string `yaml:"state"`
	Backups string `yaml:"backups"`
	Keys    string `yaml:"keys"`
	// ClientConfigs — легаси-каталог выданных .conf. Нужен только миграции
	// приватных ключей (задача 4); когда каталог опустел, поле можно убрать.
	ClientConfigs string `yaml:"client_configs"`
}

// StateDir — каталог, в котором живёт состояние интерфейса. defaults.json и
// pending-interface.json своих полей в конфиге не имеют и лежат здесь: два
// файла состояния одного интерфейса, разъехавшиеся по разным каталогам из-за
// опечатки, дали бы панель, которая при старте ищет pending не там, где его
// оставила (раздел 5.5 спеки).
//
// Строится через path, а не filepath: значение — путь на целевом Linux-хосте,
// а не на машине, где выполняется код (панель разрабатывается на Windows).
func (i Interface) StateDir() string { return path.Dir(i.State()) }

func (i Interface) State() string { return i.Storage.State }

func (i Interface) DefaultsPath() string {
	return path.Join(i.StateDir(), "defaults.json")
}

func (i Interface) PendingPath() string {
	return path.Join(i.StateDir(), "pending-interface.json")
}

// interfaceIDPattern — id интерфейса становится частью пути на диске и
// сегментом URL, поэтому разрешены только slug-символы.
var interfaceIDPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// Умолчания секции client:, вынесенные из Default() в именованные
// константы. Вынос не косметический: те же значения нужны планировщику
// подключения интерфейса (iface.PlanAttach — блок, который он собирает,
// обязан по набору заполненных полей сойтись с рукописным блоком
// deploy/config.example.yaml), и второй литерал в другом пакете разошёлся
// бы с этим при первой же правке, ничего при этом не сломав заметно:
// расхождение проявляется не отказом, а тем, что выданные клиентские
// конфиги ТИШЕ рукописных — и сказать об этом оператору некому.
//
// Джиттера (Jc/Jmin/Jmax) здесь нет намеренно: он не константа, а
// генерируется в диапазонах раздела 6 спеки 2026-08-24 (issuer.GenerateJitter).
const (
	// DefaultAllowedIPs — полный туннель. Пустое значение config.Validate
	// отвергает, то есть поле обязано быть заполнено хоть чем-то.
	DefaultAllowedIPs = "0.0.0.0/0"
	// DefaultKeepalive — диапазон секунд, а не одно число: одинаковый
	// интервал keepalive у всех пиров сам по себе различим на транспорте.
	DefaultKeepalive = "22-30"
)

// Default возвращает конфиг с умолчаниями раздела 11 спеки: один интерфейс —
// боевой awg3 в его исходной, ещё не мультиинтерфейсной раскладке путей.
// Используется тестами как готовый валидный конфиг; поля auth заполняются
// отдельно.
func Default() *Config {
	return &Config{
		Listen: "10.11.0.1:8081",
		Auth:   Auth{User: "admin"},
		Interfaces: []Interface{
			{
				ID:        "awg3",
				Title:     "awg3",
				Interface: "awg3",
				Config:    "/etc/amnezia/amneziawg/awg3.conf",
				BinDir:    "/opt/awg3/bin",
				Client: Client{
					Endpoint:            "203.0.113.10:51772",
					AllowedIPs:          DefaultAllowedIPs,
					PersistentKeepalive: DefaultKeepalive,
				},
				Storage: Storage{
					State:         "/var/lib/awg3panel/peers.json",
					Backups:       "/var/lib/awg3panel/backups",
					Keys:          "/var/lib/awg3panel/keys",
					ClientConfigs: "/var/lib/awg3panel/clients",
				},
			},
		},
	}
}

func Load(configPath string) (*Config, error) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("чтение конфига %s: %w", configPath, err)
	}
	c, err := Parse(raw)
	if err != nil {
		// decodeErr — особый случай: у Load исторически (до разделения на
		// Load+Parse) был свой текст для отказа decode-стадии, ДРУГОЙ, чем
		// для migrateLegacy/Validate — "разбор конфига %s: %w", а не общее
		// "конфиг %s: %w". Один общий Errorf ниже не может дать оба текста
		// сразу, поэтому decode проверяется отдельно, ДО общего случая.
		var de *decodeErr
		if errors.As(err, &de) {
			return nil, fmt.Errorf("разбор конфига %s: %w", configPath, de.err)
		}
		return nil, fmt.Errorf("конфиг %s: %w", configPath, err)
	}
	// Path заполняется здесь, а не в Parse: Parse работает с уже
	// прочитанными байтами (её зовут и без файла, см. её докстринг) и не
	// знает, откуда они взялись. Load — единственное место, которому путь
	// известен.
	if os.Getenv("AWG3PANEL_SYSTEMD") == "1" {
		if err := c.validateService(); err != nil {
			return nil, fmt.Errorf("конфиг %s: %w", configPath, err)
		}
	}
	c.Path = configPath
	return c, nil
}

// decodeErr отличает отказ decode-стадии Parse от отказов
// migrateLegacy/Validate — см. комментарий у ветки errors.As в Load.
// Unwrap отдаёт исходную ошибку yaml.Decode НЕобёрнутой, чтобы Load мог
// подставить её в СВОЙ текст, не удваивая "разбор:" (Error() ниже даёт то
// же с префиксом — для случая, когда Parse вызван напрямую, в обход
// Load, и путь к файлу подставить некому).
type decodeErr struct{ err error }

func (e *decodeErr) Error() string { return "разбор: " + e.err.Error() }
func (e *decodeErr) Unwrap() error { return e.err }

// Parse разбирает и валидирует конфиг из уже прочитанных байт — то же
// самое, что делает Load после os.ReadFile, но без проверок локального хоста,
// которые Load выполняет только при запуске из systemd-юнита панели.
//
// Вынесена ради кода, который читает config.yaml через СВОЮ абстракцию
// файловой системы, а не os (например, iface.Host — подставной в тестах,
// реальный на боевом хосте): такой код обязан проверять содержимое ТЕМ ЖЕ
// разбором и валидацией, что и Load, не пытаясь заставить свою абстракцию
// притворяться os.ReadFile ради одной проверки (iface.Apply, постусловие
// раздела 6А.5 спеки 2026-08-25 — задача 7, ревью, круг 2).
func Parse(raw []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, &decodeErr{err}
	}
	if err := c.migrateLegacy(); err != nil {
		return nil, err
	}
	// Заголовок по умолчанию — id: иначе вкладка интерфейса в UI была бы
	// пустой. Присваивается здесь, а не в Validate(), потому что Validate
	// вызывается и на уже полностью готовых структурах (см. тесты валидации),
	// где молчаливая мутация Title была бы неожиданной.
	for i := range c.Interfaces {
		if c.Interfaces[i].Title == "" {
			c.Interfaces[i].Title = c.Interfaces[i].ID
		}
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// migrateLegacy сворачивает старую одноинтерфейсную форму конфига в список
// из одного элемента. Смешение форм — ошибка, а не приоритет одной над
// другой: оператор, у которого в файле есть обе, не знает, какая действует,
// и молчаливый выбор панели сделает его правым ровно в половине случаев.
func (c *Config) migrateLegacy() error {
	hasLegacy := c.LegacyAWG != nil || c.LegacyClient != nil || c.LegacyStorage != nil
	if !hasLegacy {
		return nil
	}
	if len(c.Interfaces) > 0 {
		return fmt.Errorf("в конфиге есть и interfaces:, и старые секции awg:/client:/storage: — " +
			"оставьте одну форму")
	}
	if c.LegacyAWG == nil || c.LegacyStorage == nil {
		return fmt.Errorf("старая форма конфига неполна: нужны секции awg: и storage:")
	}
	st := *c.LegacyStorage
	if st.Keys == "" && st.State != "" {
		// Путь на целевом Linux-хосте — считается через path, а не filepath
		// (см. комментарий у StateDir).
		st.Keys = path.Join(path.Dir(st.State), "keys")
	}
	var cl Client
	if c.LegacyClient != nil {
		cl = *c.LegacyClient
	}
	c.Interfaces = []Interface{{
		ID: "default", Title: c.LegacyAWG.Interface,
		Interface: c.LegacyAWG.Interface, Config: c.LegacyAWG.Config,
		BinDir: c.LegacyAWG.BinDir, InterfaceEdit: false,
		Client: cl, Storage: st,
	}}
	c.LegacyAWG, c.LegacyClient, c.LegacyStorage = nil, nil, nil
	return nil
}

func (c *Config) Validate() error {
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: не в формате адрес:порт: %w", c.Listen, err)
	}
	if !validPort(port) {
		return fmt.Errorf("listen %q: некорректный порт %q", c.Listen, port)
	}
	// Панель не выставляется наружу ни при каких условиях (раздел 10 спеки):
	// слушать разрешено только конкретный адрес туннеля.
	ip := net.ParseIP(host)
	if host == "" || ip.IsUnspecified() {
		return fmt.Errorf("listen %q: слушать на всех адресах запрещено, укажите адрес туннеля", c.Listen)
	}
	if ip == nil {
		return fmt.Errorf("listen %q: %q не IP-адрес", c.Listen, host)
	}
	if c.Auth.User == "" {
		return fmt.Errorf("auth.user пуст")
	}
	if !strings.HasPrefix(c.Auth.Bcrypt, "$2") {
		return fmt.Errorf("auth.bcrypt пуст или не bcrypt-хеш")
	}

	if len(c.Interfaces) == 0 {
		return fmt.Errorf("не задан ни один интерфейс")
	}

	// Каждый интерфейс самодостаточен (раздел 5.1 спеки): id и управляемое
	// устройство не повторяются, а config/state/backups/keys (и производный
	// от state каталог — см. ниже) не пересекаются между интерфейсами —
	// общий файл означал бы, что Reconcile одного вычищает пиров другого.
	seenID := map[string]bool{}
	seenIface := map[string]string{}
	type configuredPath struct {
		value, owner string
		exclusiveDir bool
	}
	var seenPaths []configuredPath
	for _, iface := range c.Interfaces {
		if !interfaceIDPattern.MatchString(iface.ID) {
			return fmt.Errorf("interfaces: id %q не slug: разрешены строчные латинские буквы, цифры и дефис, 1-32 символа", iface.ID)
		}
		if seenID[iface.ID] {
			return fmt.Errorf("interfaces: id %q повторяется", iface.ID)
		}
		seenID[iface.ID] = true

		if !validInterfaceName(iface.Interface) {
			return fmt.Errorf("interfaces[%s].interface = %q: некорректное имя устройства", iface.ID, iface.Interface)
		}
		if owner, ok := seenIface[iface.Interface]; ok {
			return fmt.Errorf("interfaces[%s]: устройство %q уже управляется интерфейсом %q — два интерфейса не могут делить одно устройство",
				iface.ID, iface.Interface, owner)
		}
		seenIface[iface.Interface] = iface.ID

		if iface.BinDir == "" {
			return fmt.Errorf("interfaces[%s].bin_dir пуст", iface.ID)
		}
		if !filepath.IsAbs(iface.BinDir) && !strings.HasPrefix(iface.BinDir, "/") {
			return fmt.Errorf("interfaces[%s].bin_dir = %q: требуется абсолютный путь", iface.ID, iface.BinDir)
		}

		for _, field := range []struct {
			name, value  string
			exclusiveDir bool
		}{
			{"config", iface.Config, false},
			{"storage.state", iface.Storage.State, false},
			{"storage.backups", iface.Storage.Backups, true},
			{"storage.keys", iface.Storage.Keys, true},
			// Не буквальное поле конфига, а производный каталог
			// (path.Dir от storage.state, см. Interface.StateDir) — в нём
			// лежат defaults.json и pending-interface.json. Без этой строки
			// (находка финального ревью, I3) два интерфейса, чьи state
			// проходят проверку выше как РАЗНЫЕ строки (например,
			// "/var/lib/awg3panel/peers.json" и
			// "/var/lib/awg3panel/peers-awg31.json" — разные имена файлов),
			// но лежат В ОДНОМ каталоге, проходили валидацию, хотя
			// DefaultsPath()/PendingPath() у них совпадали: правка умолчаний
			// одного интерфейса молча меняла умолчания другого.
			{"storage.state (каталог defaults.json/pending-interface.json)", iface.StateDir(), false},
		} {
			if field.value == "" {
				return fmt.Errorf("interfaces[%s].%s пуст", iface.ID, field.name)
			}
			if !filepath.IsAbs(field.value) && !strings.HasPrefix(field.value, "/") {
				return fmt.Errorf("interfaces[%s].%s = %q: требуется абсолютный путь", iface.ID, field.name, field.value)
			}
			value := path.Clean(filepath.ToSlash(field.value))
			for _, other := range seenPaths {
				if value == other.value ||
					field.exclusiveDir && nestedPath(other.value, value) ||
					other.exclusiveDir && nestedPath(value, other.value) {
					return fmt.Errorf("interfaces[%s].%s = %q: пересекается с путём %q интерфейса %q",
						iface.ID, field.name, field.value, other.value, other.owner)
				}
			}
			seenPaths = append(seenPaths, configuredPath{value, iface.ID, field.exclusiveDir})
		}

		ehost, eport, err := net.SplitHostPort(iface.Client.Endpoint)
		if err != nil {
			return fmt.Errorf("interfaces[%s].client.endpoint %q: не в формате адрес:порт: %w", iface.ID, iface.Client.Endpoint, err)
		}
		if ehost == "" || !validPort(eport) {
			return fmt.Errorf("interfaces[%s].client.endpoint %q: пустой адрес или некорректный порт", iface.ID, iface.Client.Endpoint)
		}
		if iface.Client.AllowedIPs == "" {
			return fmt.Errorf("interfaces[%s].client.allowed_ips пуст", iface.ID)
		}
	}

	return nil
}

func nestedPath(candidate, directory string) bool {
	return candidate != directory && strings.HasPrefix(candidate, strings.TrimRight(directory, "/")+"/")
}

var interfaceNamePattern = regexp.MustCompile(`^[A-Za-z0-9_+=.-]{1,15}$`)

func validInterfaceName(name string) bool {
	return interfaceNamePattern.MatchString(name) && name != "." && name != ".." && !strings.HasPrefix(name, "-")
}

func validPort(port string) bool {
	p, err := strconv.Atoi(port)
	return err == nil && p >= 1 && p <= 65535
}
