package issuer

import (
	"errors"
	"fmt"
	"sync"

	"github.com/Jkaotlic/awg3-panel/internal/config"
	"github.com/Jkaotlic/awg3-panel/internal/runtime"
	"github.com/Jkaotlic/awg3-panel/internal/wgconf"
)

// ErrInvalidInput и ErrNotFound помечают ошибки, вызванные ЗАПРОСОМ
// пользователя, а не состоянием сервера: пустое имя, имя длиннее предела,
// неизвестный id. Их текст сочинён здесь целиком и не содержит ни ключей,
// ни PSK, ни путей — поэтому web-слой вправе показать его пользователю
// (4xx). Всё остальное — внутренние ошибки: наружу уходит родовая
// формулировка, подробности только в лог (см. web.writeError, защита из
// ревью Task 11).
var (
	ErrInvalidInput = errors.New("некорректные данные запроса")
	ErrNotFound     = errors.New("пир не найден")
)

// ErrStateConflict помечает расхождение peers.json с живым устройством,
// обнаруженное ДО применения мутации (см. checkRotateStateMatchesServer) —
// находка финального ревью I4. Не ErrInvalidInput: то, что прислал
// оператор, тут ни при чём — расхождение возникло раньше, само по себе. Не
// ErrPostcondition (apply.go): та означает «мутация УЖЕ применена к
// устройству, а после проверки состояние разошлось со снимком, изменения
// откачены» — здесь же применения не было вовсе, отказ ранний и объяснимый.
// Раньше эта ошибка была обёрнута именно в ErrPostcondition, statusFor давала
// ей 500, а writeError на 5xx стирает текст в «внутренняя ошибка» — причина
// уходила только в journal, оператор её не видел. Собственный класс даёт
// собственный (4xx) код в statusFor: 409 подходит по смыслу «состояние
// конфликтует», а не «сломалось что-то внутри».
var ErrStateConflict = errors.New("состояние пира разошлось с сервером")

type Service struct {
	iface   config.Interface
	listen  string
	r       runtime.Runner
	applier *Applier
	// keys — хранилище приватных ключей клиентских пиров (задача 4).
	// Появилось вместе с задачей 5: клиентский .conf больше не хранится
	// файлом в Storage.ClientConfigs, а собирается заново при каждой выдаче
	// из этого ключа, живого [Interface] сервера, оверрайдов пира и
	// умолчаний интерфейса (раздел 5.2 спеки).
	keys *KeyStore

	// stateSeq — счётчик в именах снимков состояния (snapshot, statebackup.go):
	// две мутации в одну секунду не должны давать одно имя.
	stateSeq int

	// defaultsLoggedOnce ограничивает строку про игнорируемую секцию client
	// (см. defaults() ниже) ОДНИМ разом за жизнь процесса на этот интерфейс.
	// defaults() дёргается лениво — из Add, Rotate, configFor и экспортированного
	// Defaults() — сколько угодно раз за время работы панели, и log.Printf без
	// этой защиты на каждый вызов заспамил бы журнал (находка ревью задачи 16).
	defaultsLoggedOnce sync.Once

	// version, versionRead — кэш версии бинаря amneziawg-go (задача 10).
	// Версия не меняется без рестарта сервиса, а Summary опрашивается
	// консолью раз в 10 секунд — второй и все последующие вызовы обязаны
	// брать значение отсюда, не трогая Runner. versionRead взводится и при
	// успехе, и при отказе чтения: отказ тоже кэшируется навсегда, иначе
	// недоступный бинарь (снесли пакет, отобрали права) заново дёргал бы exec
	// на КАЖДОМ опросе консоли — то самое злоупотребление, ради которого
	// задача помечена особо бережной. version в этом случае остаётся пустым.
	version     string
	versionRead bool

	// mu даёт согласованный снимок читателям внутри процесса и сериализует
	// выбор адреса, изменение устройства и сохранение метаданных.
	// beginWrite добавляет межпроцессную блокировку для CLI и демона.
	mu sync.Mutex
}

func New(iface config.Interface, listen string, r runtime.Runner) *Service {
	return &Service{
		iface:   iface,
		listen:  listen,
		r:       r,
		applier: NewApplier(r, iface.Interface, iface.Config, iface.Storage.Backups),
		keys:    NewKeyStore(iface.Storage.Keys),
	}
}

// ListenAddr возвращает адрес, на котором слушает демон (s.listen — то же
// значение cfg.Listen, с которым Service был создан через New).
//
// Единственный потребитель — CLI-мутации (cmd/awg3panel/cli.go,
// refuseIfDaemonRunning, Task 14): Service.mu (см. комментарий к полю)
// сериализует мутации только внутри ОДНОГО процесса, а CLI-команда — это
// отдельный процесс со своим экземпляром Service и своим мьютексом. Чтобы
// CLI мог хотя бы посоветоваться сам с собой о том, не занят ли этот адрес
// демоном, ему нужен доступ к этому значению — без протаскивания
// *config.Config через сигнатуру runCLI, которая фиксирована планом задачи.
func (s *Service) ListenAddr() string {
	return s.listen
}

// ServerPublicKey вычисляет публичный ключ сервера из приватного через
// awg pubkey — единый источник, без отдельного .pub-файла, который может
// разъехаться с конфигом (раздел 7.3 спеки).
func (s *Service) ServerPublicKey() (string, error) {
	_, c, err := s.readConf()
	if err != nil {
		return "", err
	}
	return s.serverPublicKey(c)
}

func (s *Service) serverPublicKey(c *wgconf.Config) (string, error) {
	priv := c.Interface.Get("PrivateKey")
	if priv == "" {
		return "", fmt.Errorf("в серверном [Interface] нет PrivateKey")
	}
	return s.r.PubKey(priv)
}
