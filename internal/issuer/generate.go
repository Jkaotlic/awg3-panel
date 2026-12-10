package issuer

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"github.com/Jkaotlic/awg3-panel/internal/warpsignature"
)

// randRange возвращает целое из [lo, hi] включительно, читая источник.
// Источник параметром, а не crypto/rand.Reader внутри: генератор параметров
// обфускации обязан проверяться тестом на предсказуемом источнике, а
// math/rand здесь недопустим — параметры обфускации, выбранные
// предсказуемым генератором, обфускацией не являются.
func randRange(rnd io.Reader, lo, hi int) (int, error) {
	if lo > hi {
		return 0, fmt.Errorf("диапазон задом наперёд: %d..%d", lo, hi)
	}
	n, err := rand.Int(rnd, big.NewInt(int64(hi-lo+1)))
	if err != nil {
		return 0, fmt.Errorf("источник случайности: %w", err)
	}
	return lo + int(n.Int64()), nil
}

// Jitter — тройка клиентских параметров junk-пакетов. Сервер о ней не знает:
// в боевом awg3.conf этих полей нет вовсе (проверено 24.08.2026), они живут
// только в defaults.json и в оверрайдах пира. Поэтому генерация джиттера
// физически не может задеть живой туннель.
type Jitter struct {
	Jc   int `json:"jc"`
	Jmin int `json:"jmin"`
	Jmax int `json:"jmax"`
}

// GenerateJitter выдаёт тройку в диапазонах раздела 6.2 спеки 2026-08-24.
// Потолок Jmax — 1000 по построению, а не по явному зажиму: Jmin ∈
// [64,150], span ∈ [200,600], значит Jmax = Jmin+span ∈ [264,750] — заведомо
// меньше MTU боевых хостов (1280) при ЛЮБОЙ комбинации слагаемых. Зажим
// "if jmax > 1000 { jmax = 1000 }" здесь стоял раньше и был мёртвым кодом
// (750 < 1000 всегда): хуже, чем бесполезен, он маскировал бы будущую
// ошибку — если кто-то расширит span, например, до 900, Jmax молча упрётся
// в 1000 вместо честной 850, и никто не заметит расхождения с MTU. Сторож
// теперь — TestGenerateJitterДержитсяДиапазонов (internal/issuer/
// generate_test.go): она падает на первом же Jmax > 1000, то есть на самом
// расширении диапазонов, а не тихо проглатывает его зажимом (находка ревью
// задачи 8, Important #2).
// Границы Jc и Jmin сверены 25.08.2026 с генератором Any-Tech-ARCHITECT
// (MIT, github.com/Vadim-Khristenko/Any-Tech-ARCHITECT) — самой полной из
// известных реализаций правил AmneziaWG:
//
//	Jc: у них пресеты 0/3/5/7/10 с подписями «отключено / оптимально /
//	рекомендуемо / усиленный / максимальный» и умолчание 5. Каждый мусорный
//	пакет уходит ДО рукопожатия, то есть прямо добавляет задержку на каждом
//	перевыпуске ключа (у нас это раз в 115-140 с). Прежний потолок 10
//	доставал до их «максимального»; новый 7 — до «усиленного», а разброс
//	4..7 сохраняет переменность, ради которой диапазон и нужен.
//
//	Jmin: их самая низкая полоса размеров начинается с 64, ниже их генератор
//	не выдаёт никогда. Прежний пол 50 не нарушал ни одного правила
//	протокола, но давал значения, которых у чужих конфигов не бывает, — то
//	есть сам по себе слабый различитель.
func GenerateJitter(rnd io.Reader) (Jitter, error) {
	jc, err := randRange(rnd, 4, 7)
	if err != nil {
		return Jitter{}, err
	}
	jmin, err := randRange(rnd, 64, 150)
	if err != nil {
		return Jitter{}, err
	}
	span, err := randRange(rnd, 200, 600)
	if err != nil {
		return Jitter{}, err
	}
	jmax := jmin + span
	return Jitter{Jc: jc, Jmin: jmin, Jmax: jmax}, nil
}

// HRange — полоса значений заголовка. AmneziaWG допускает и одиночное
// число, и диапазон «x-y», но одиночное значение означает, что КАЖДЫЙ пакет
// данного типа несёт одну и ту же четырёхбайтовую константу — идеальный
// отпечаток сервера, который DPI ловит одним сравнением, увидев его
// однажды. Полоса заставляет значение меняться от пакета к пакету.
type HRange struct {
	Lo uint32 `json:"lo"`
	Hi uint32 `json:"hi"`
}

func (r HRange) String() string {
	return strconv.FormatUint(uint64(r.Lo), 10) + "-" + strconv.FormatUint(uint64(r.Hi), 10)
}

// hRanges строит четыре НЕПЕРЕСЕКАЮЩИЕСЯ полосы. Ширины у H1..H3 и у H4
// РАЗНЫЕ, и это не вкусовщина: при RandomTrailers = on приёмник примеряет
// КАЖДЫЙ транспортный пакет к полосам H1..H3 и молча теряет долю
// (W1+W2+W3)/2³² исправных пакетов (механизм разобран в
// TestПолосыH1H3УзкиеИначеТеряютсяПакеты; на боевом эталоне это стоило
// 16.9 % потерь в каждую сторону). Полоса H4 в этой цене не участвует —
// ветка transport в DeterminePacketTypeAndPadding проверяется последней и
// ни с чем не конкурирует, — поэтому широкой остаётся именно она, там, где
// 99.9 % пакетов и вся видимая наблюдателю энтропия.
//
// Пространство 5…INT32_MAX
// делится на четыре равные четверти, и полоса i выбирается ВНУТРИ своей
// четверти — поэтому пересечься полосы не могут по построению, а не потому
// что мы это потом проверили. Пересечение сервер отвергает на старте, и
// генератор, способный его выдать, был бы генератором нерабочих конфигов.
// GenerateHRanges строит четыре непересекающиеся полосы H1..H4 в допустимом
// signed-int32 пространстве 5…2147483647 (узкие H1..H3 и широкая H4).
func GenerateHRanges(rnd io.Reader) ([4]HRange, error) {
	return hRanges(rnd)
}

func hRanges(rnd io.Reader) ([4]HRange, error) {
	const minH, maxH = 5, 2147483647
	const quarter = (maxH - minH) / 4
	// H1..H3 — рукопожатия. Полоса нужна лишь затем, чтобы значение не было
	// константой, а платится за неё молча потерянными транспортными пакетами,
	// поэтому она узкая. Ориентир — канонический образец протокола
	// (H1 = 666067622-666092814) шириной 25 192.
	const handshakeWidthLo, handshakeWidthHi = 10_000, 30_000
	// H4 — транспорт. Его ширина ничего не стоит.
	const transportWidthLo, transportWidthHi = 50_000_000, 400_000_000
	var out [4]HRange
	for i := 0; i < 4; i++ {
		lo := minH + i*quarter
		hi := lo + quarter - 1
		widthLo, widthHi := handshakeWidthLo, handshakeWidthHi
		if i == 3 {
			widthLo, widthHi = transportWidthLo, transportWidthHi
		}
		width, err := randRange(rnd, widthLo, widthHi)
		if err != nil {
			return out, err
		}
		// Зажим "if width > hi-lo { width = hi - lo }" стоял здесь и был
		// мёртвым кодом: width ≤ 400 000 000 по построению randRange выше (а
		// у H1..H3 теперь и вовсе ≤ 30 000), а
		// hi-lo = quarter-1 = 536 870 909 при текущих minH/maxH — четверть
		// пространства ЗАВЕДОМО шире максимально возможной ширины полосы, и
		// сработать зажим не мог никогда (находка финального ревью #6, как
		// мёртвый Jmax-зажим в GenerateJitter выше по файлу). Он вводил в
		// заблуждение читателя, будто полоса способна оказаться Уже
		// сгенерированного width — такого не бывает.
		start, err := randRange(rnd, lo, hi-width)
		if err != nil {
			return out, err
		}
		out[i] = HRange{Lo: uint32(start), Hi: uint32(start + width)}
	}
	return out, nil
}

// InterfaceParams — комплект параметров для НОВОГО интерфейса.
//
// Этот тип не умеет применяться. У него нет и не будет метода, пишущего в
// серверный конфиг: правило 2 репозитория запрещает существование кода,
// способного изменить [Interface], и генерация — не исключение из него.
// Комплект печатается текстом, оператор накатывает его руками при подъёме
// нового туннеля.
type InterfaceParams struct {
	S1 int `json:"s1"`
	S2 int `json:"s2"`
	S3 int `json:"s3"`
	S4 int `json:"s4"`

	H1 HRange `json:"h1"`
	H2 HRange `json:"h2"`
	H3 HRange `json:"h3"`
	H4 HRange `json:"h4"`

	HeaderProtectionKey    string `json:"header_protection_key"`
	ContentPaddingAddition string `json:"content_padding_addition"`
	Jitter                 Jitter `json:"jitter"`

	// I1 — сигнатурный пакет профиля мимикрии, переданного в
	// GenerateInterfaceParams (см. GenerateSignatureFor). Клиентское поле:
	// оно ОДНОСТОРОННЕЕ (README amneziawg-go — "no need to specify it on
	// both sides"), сервер о нём не знает, и в ServerBlock оно поэтому не
	// печатается — печатать было бы некуда, в [Interface] такого поля нет.
	I1 string `json:"i1"`

	// ListenPort — канонический порт того же профиля мимикрии, что и I1
	// выше (раздел 5.7 спеки 2026-08-25). GenerateInterfaceParams заполняет
	// оба поля из ОДНОГО параметра profile одним вызовом PortForProfile —
	// они не могут разойтись между собой так, как расходились до находки
	// финального ревью ветки mimicry-profiles, когда I1 генерировался внутри
	// GenerateInterfaceParams одним (фиксированным) профилем, а ListenPort
	// подставлялся вызывающим кодом снаружи другим, явно выбранным. В
	// отличие от I1 (клиентское, одностороннее поле) ListenPort — часть
	// серверного [Interface] и печатается ServerBlock() первой строкой:
	// оператор, поднимающий новый туннель, получает согласованную пару
	// «порт + параметры обфускации» сразу и не должен помнить таблицу
	// profilePort.
	ListenPort int `json:"listen_port"`
}

// Длины сообщений WireGuard ДО паддинга. Паддинг S1..S3 ставится ровно затем,
// чтобы три типа сообщений различались ПО ДЛИНЕ: наблюдателю, считающему
// длины, иначе не нужно ничего расшифровывать, чтобы отличить рукопожатие от
// cookie reply.
const (
	msgInitiationSize = 148
	msgResponseSize   = 92
	msgCookieSize     = 64
)

// sizesCollide сообщает, дают ли S1..S3 два одинаковых по длине типа
// сообщения.
//
// Правило выражено через САМИ ДЛИНЫ, а не через три вынесенных смещения
// (S2 != S1+56, S3 != S1+84, S3 != S2+28), и это намеренно: смещение можно
// списать неверно и годами не замечать. Any-Tech-ARCHITECT (MIT, Vadim
// Khristenko) поймал у себя ровно это — два смещения из трёх были записаны
// как размеры сообщений вместо разностей, инструмент предупреждал о паре,
// которая совпасть не может, и молчал о реальной (их issue #7). Разность
// длин, посчитанную на месте, списать нельзя.
func sizesCollide(s1, s2, s3 int) bool {
	initiation, response, cookie := msgInitiationSize+s1, msgResponseSize+s2, msgCookieSize+s3
	return initiation == response || initiation == cookie || response == cookie
}

// GenerateInterfaceParams — диапазоны и правила раздела 6 спеки 2026-08-24,
// плюс I1 и ListenPort выбранного профиля мимикрии (раздел 5.7 спеки
// 2026-08-25).
//
// profile — обязательный параметр, а не внутреннее умолчание функции.
// Раньше (до находки финального ревью ветки mimicry-profiles) функция сама
// решала за вызывающего — безусловно собирала DNS-пакет через прежнюю
// GenerateSignaturePacket, — а единственный вызывающий,
// handleGenerateInterfaceParams, всё равно перегенерировал I1 нужным
// профилем поверх и переписывал ListenPort отдельной строкой: первая
// генерация I1 уходила в мусор на каждом запросе, а метод, дающий кит через
// ServerBlock() без этой перезаписи (как делает
// TestServerBlockНесётВсеОбязательныеПоля), тихо получал бы ListenPort = 0
// — правдоподобную на вид, но нерабочую первую строку [Interface]. Профиль
// параметром убирает оба риска разом: I1 и ListenPort берутся из одного
// источника одним вызовом ниже.
func GenerateInterfaceParams(rnd io.Reader, profile MimicryProfile) (InterfaceParams, error) {
	var p InterfaceParams
	var err error
	// S1..S4 РАВНЫ — замер 05.09.2026 на боевом awgref и разбор
	// device/receive.go (DeterminePacketTypeAndPadding): при RandomTrailers = on
	// каждая ветка классификатора читает 4 байта заголовка по СВОЕМУ смещению
	// S, и при S1 ≠ S4 транспортный пакет длиннее S1+148 примеряется к H1 по
	// случайным байтам — с вероятностью ширина(H1)/2³² он молча уходит в очередь
	// рукопожатий и умирает на MAC1 без счётчика (amneziawg-go #186, kmod #226).
	// При равных S ветка читает НАСТОЯЩЕЕ поле типа транспортного пакета —
	// значение из H4, а H1..H3 с ним не пересекаются, — и кража становится
	// невозможной, а не «маловероятной». То же рекомендует docs.amnezia.org
	// («при RandomTrailers задавайте одинаковые S1..S4»), и вендор в
	// amnezia-client 5.0.2.1 снял своё прежнее требование уникальности S.
	// Правило неколлизий длин (sizesCollide) при равных S выполняется само:
	// 148+S ≠ 92+S ≠ 64+S. Коридор 12..32: ≥ 12 — нонс ChaCha20 защиты
	// заголовков, ≤ 32 — потолок S4, который падит КАЖДЫЙ транспортный пакет.
	sz, err := randRange(rnd, 12, 32)
	if err != nil {
		return InterfaceParams{}, err
	}
	p.S1, p.S2, p.S3, p.S4 = sz, sz, sz, sz
	if sizesCollide(p.S1, p.S2, p.S3) {
		return InterfaceParams{}, fmt.Errorf("внутренняя ошибка: равные S дали совпадение длин сообщений")
	}

	// H1..H4: непересекающиеся полосы, не меньше 5 — значения 1..4 заняты
	// стандартными типами пакетов WireGuard. Потолок INT32_MAX, а не
	// UINT32_MAX: клиенты со знаковым разбором на большем ломаются.
	// Непересечение обеспечивает сама hRanges построением по четвертям
	// пространства значений (см. её комментарий) — дедупликация здесь не
	// нужна, а вместе с ней не нужен и ограничитель попыток: полосы физически
	// не могут совпасть, сколько бы раз функция ни вызывалась.
	hs, err := hRanges(rnd)
	if err != nil {
		return InterfaceParams{}, err
	}
	p.H1, p.H2, p.H3, p.H4 = hs[0], hs[1], hs[2], hs[3]

	// 32 байта в base64 — проверено по живому /etc/amnezia/amneziawg/awg3.conf
	// 24.08.2026. Стороннее README обещает hex; при расхождении документации
	// с живым конфигом источником правды считается живой конфиг.
	key := make([]byte, 32)
	if _, err := io.ReadFull(rnd, key); err != nil {
		return InterfaceParams{}, fmt.Errorf("источник случайности: %w", err)
	}
	p.HeaderProtectionKey = base64.StdEncoding.EncodeToString(key)

	cpa, err := randRange(rnd, 64, 128)
	if err != nil {
		return InterfaceParams{}, err
	}
	p.ContentPaddingAddition = fmt.Sprintf("0-%d", cpa)

	if p.Jitter, err = GenerateJitter(rnd); err != nil {
		return InterfaceParams{}, err
	}

	if p.I1, err = GenerateSignatureFor(rnd, profile); err != nil {
		return InterfaceParams{}, err
	}
	// profile уже прошёл GenerateSignatureFor выше без ошибки, то есть это
	// один из трёх ключей profilePort — PortForProfile для него гарантированно
	// найдёт порт, второй результат здесь не признак ошибки, а формальность.
	p.ListenPort, _ = PortForProfile(profile)
	return p, nil
}

// ServerBlock — текст полей для вставки в [Interface] нового сервера.
// Порядок фиксирован списком, а не обходом карты: один и тот же комплект
// обязан давать один и тот же текст. ListenPort печатается ПЕРВОЙ строкой
// (раздел 5.7 спеки 2026-08-25) — оператор, поднимающий новый туннель,
// первым делом должен открыть порт и указать его в [Interface], и порт
// профиля мимикрии здесь единственно верный: он обязан совпадать с тем, по
// которому ProfileForPort вернёт тот же профиль, иначе сигнатурный пакет I1
// ниже придёт на порт, который его не объясняет (раздел 1 спеки).
func (p InterfaceParams) ServerBlock() string {
	return fmt.Sprintf(
		"ListenPort = %d\n"+
			"S1 = %d\nS2 = %d\nS3 = %d\nS4 = %d\n"+
			"H1 = %s\nH2 = %s\nH3 = %s\nH4 = %s\n"+
			"HeaderProtectionKey = %s\nContentPaddingAddition = %s\n"+
			// Флаги 3.1 — часть комплекта, а не опция: без них оператор получал
			// бы «эталон» уровня 3.0 и включал бы их руками. RandomTrailers
			// ДВУСТОРОННИЙ (приёмник разбирает хвост по своему флагу,
			// receive.go), DisableCookies односторонний — клиенту переносится
			// через ExtractObfuscation безвредно, но совпадать не обязан.
			"RandomTrailers = on\nDisableCookies = on\n",
		p.ListenPort,
		p.S1, p.S2, p.S3, p.S4, p.H1.String(), p.H2.String(), p.H3.String(), p.H4.String(),
		p.HeaderProtectionKey, p.ContentPaddingAddition)
}

// MimicryProfile — какой чужой протокол имитирует сигнатурный пакет I1.
// Константы ниже — допустимые значения; строка выбрана
// типом (а не iota), потому что профиль путешествует как есть в HTTP JSON
// (тело запроса generate/signature, query interface-params) и в логах —
// незачем городить отдельный маппинг строка↔число для сериализации того,
// что и так строка по природе.
type MimicryProfile string

const (
	MimicryQUIC MimicryProfile = "quic"
	MimicryDNS  MimicryProfile = "dns"
	MimicrySTUN MimicryProfile = "stun"
	MimicrySIP  MimicryProfile = "sip"
	MimicryDTLS MimicryProfile = "dtls"
)

// profilePort — ЕДИНСТВЕННАЯ таблица соответствия «профиль → канонический
// порт» (раздел 5.1 спеки 2026-08-25). ProfileForPort и PortForProfile ниже
// читают только её: обратного поиска второй картой здесь нет и не должно
// появиться — при добавлении профиля достаточно дописать одну строку сюда,
// а не синхронизировать две структуры вручную, которые иначе разойдутся при
// первой же правке и разведут подсказку порта в комплекте параметров с
// автоматическим выбором профиля по порту интерфейса.
var profilePort = map[MimicryProfile]int{
	MimicryQUIC: 443,
	MimicryDNS:  53,
	MimicrySTUN: 3478,
	MimicrySIP:  5060,
}

// ProfileForPort ищет профиль мимикрии, чей канонический порт совпадает с
// портом интерфейса. Второй результат — не признак ошибки: у оператора
// вполне может быть туннель на нестандартном порту, и это лишь означает
// «под этот порт профиля нет» — вызывающий код сам решает, что делать
// (раздел 5.5 спеки: не сеять I1 вовсе, а не подставлять профиль по
// умолчанию).
func ProfileForPort(port int) (MimicryProfile, bool) {
	for p, pt := range profilePort {
		if pt == port {
			return p, true
		}
	}
	return "", false
}

// PortForProfile — обратный поиск по той же единственной таблице
// profilePort: подсказка порта в комплекте параметров нового интерфейса
// обязана совпадать с тем портом, по которому ProfileForPort вернёт этот же
// профиль — иначе панель советовала бы один порт, а выбирала бы профиль по
// другому.
func PortForProfile(p MimicryProfile) (int, bool) {
	if p == MimicryDTLS {
		// DTLS is an explicit CPS profile sharing the QUIC port. Automatic
		// matching still chooses QUIC from profilePort.
		p = MimicryQUIC
	}
	port, ok := profilePort[p]
	return port, ok
}

// ValidProfile разбирает строку из HTTP-запроса (тело generate/signature,
// query-параметр interface-params) в MimicryProfile. Строгий разбор: только
// точные значения ключей profilePort, включая регистр — "QUIC" или
// хвостовой пробел не распознаются, потому что тихая нормализация входа
// маскировала бы опечатку в запросе клиента панели. Пустая строка тоже "не
// распознано": различение «профиль не выбран явно» от «профиль указан
// неверно» — забота вызывающего кода (задача 2+), а не этой функции.
func ValidProfile(s string) (MimicryProfile, bool) {
	p := MimicryProfile(s)
	if _, ok := profilePort[p]; !ok {
		return "", false
	}
	return p, true
}

// ValidSignatureProfile допускает явный выбор односторонних клиентских сигнатур,
// включая DTLS (разделяющий порт 443 с QUIC), не меняя автоподбор legacy-профилей.
func ValidSignatureProfile(s string) (MimicryProfile, bool) {
	if MimicryProfile(s) == MimicryDTLS {
		return MimicryDTLS, true
	}
	return ValidProfile(s)
}

// mimicryProfileOrder — фиксированный порядок вывода профилей в подсказках
// и текстах ошибок (тот же порядок, в котором они перечислены в разделе 5.1
// спеки 2026-08-25). Обход profilePort напрямую дал бы порядок, случайный
// от вызова к вызову (map), — а текст, каждый раз перечисляющий варианты
// иначе, оператору неприятно читать и невозможно сверить между двумя
// обращениями к одному и тому же маршруту.
var mimicryProfileOrder = []MimicryProfile{MimicryQUIC, MimicryDNS, MimicrySTUN, MimicrySIP}

// ProfilePortHints форматирует ЕДИНСТВЕННУЮ таблицу profilePort в подсказку
// вида "quic: 443, dns: 53, stun: 3478" — используется маршрутом
// generate/signature (раздел 5.5 спеки 2026-08-25), когда порт интерфейса не
// соответствует ни одному профилю, а профиль не указан явно: оператору
// нужно увидеть варианты, чтобы выбрать один явно, а не запоминать таблицу
// или лезть в спеку. Читает profilePort через PortForProfile, а не заводит
// отдельный список портов — иначе при добавлении профиля эта подсказка
// расходилась бы с таблицей соответствия так же, как предупреждала бы себя
// не делать документация раздела 5.1.
func ProfilePortHints() string {
	parts := make([]string, 0, len(mimicryProfileOrder))
	for _, p := range mimicryProfileOrder {
		port, _ := PortForProfile(p) // p всегда из profilePort — mimicryProfileOrder её не расширяет.
		parts = append(parts, fmt.Sprintf("%s: %d", p, port))
	}
	return strings.Join(parts, ", ")
}

// literalTagRe находит ПЕРВЫЙ тег `<b 0x...>` в CPS-строке I1: ровно так эти
// теги печатают generateQUICSignature/generateDNSSignature/
// generateSTUNSignature (см. их код выше) — литерал байт, hex без учёта
// регистра, между `<b 0x` и `>`.
var literalTagRe = regexp.MustCompile(`<b 0x([0-9a-fA-F]+)>`)

// firstLiteralBytes достаёт байты ПЕРВОГО литерального тега `<b 0x...>` из
// CPS-строки I1. Случайные теги `<r N>` перед ним (как `<r 2>` — transaction
// ID в начале DNS-профиля) структурных признаков не несут и пропускаются —
// опознавательные байты каждого профиля (см. DetectProfile) лежат
// именно в первом литерале, а не в случайной части.
func firstLiteralBytes(i1 string) ([]byte, bool) {
	m := literalTagRe.FindStringSubmatch(i1)
	if m == nil {
		return nil, false
	}
	b, err := hex.DecodeString(m[1])
	if err != nil {
		return nil, false
	}
	return b, true
}

// DetectProfile опознаёт профиль мимикрии лежащего I1 по его СТРУКТУРНЫМ
// БАЙТАМ (раздел 5.6 спеки 2026-08-25), а не по отдельному полю рядом с
// I1 в defaults.json: такого поля не существует, а если бы оно и было,
// оператор мог заполнить defaults.json руками — метка разошлась бы с
// фактическим содержимым пакета, и предупреждение о несоответствии порта
// опиралось бы на неправду.
//
// Признаки — первые байты первого литерала `<b 0x...>` (firstLiteralBytes),
// то есть ровно то место, где каждый сборщик кладёт свою структурную часть
// раньше любых случайных байт:
//   - QUIC: старший полубайт первого байта равен 0xc — биты Header Form,
//     Fixed Bit и старший бит Long Packet Type (RFC 9000 §17.2) фиксированы,
//     младший полубайт варьируется header protection'ом (см. комментарий
//     generateQUICSignature) и потому в проверке не участвует — и следом
//     идёт версия 0x00000001;
//   - DNS-запрос: флаги 0x0100 (стандартный запрос, RFC 1035 §4.1.1) —
//     первые два байта литерала, потому что transaction ID (`<r 2>`) у DNS-
//     профиля идёт ДО литерала, а не внутри него;
//   - STUN: магическое печенье 0x2112a442 (RFC 5389 §6) на смещении 4
//     внутри 8-байтового заголовка Binding Request (тип 2 байта + длина
//     сообщения 2 байта + печенье 4 байта);
//   - SIP OPTIONS: строка запроса SIP/2.0 и строка Via с UDP.
//
// Признаки взаимно исключают друг друга по построению генераторов (первый
// байт QUIC всегда 0xc0..0xcf и не проходит DNS-проверку — старший полубайт
// 0xc, а не 0x0; первые байты STUN 0x00 0x01 не равны 0x01 0x00 DNS; и
// т.д.), поэтому порядок проверок ниже не влияет на результат для НАСТОЯЩИХ
// сгенерированных пакетов — он важен только для того, чтобы не выйти за
// границы слайса на короткой входной строке.
//
// Строка, не подошедшая ни под один шаблон, даёт false — это НЕ ошибка
// (явно оговорено разделом 5.6): пустой I1, ручной мусор в defaults.json,
// формат из будущей версии панели — всё это законные причины не опознать
// профиль, отличные от "I1 точно указывает на несогласованный порт".
func DetectProfile(i1 string) (MimicryProfile, bool) {
	b, ok := firstLiteralBytes(i1)
	if !ok {
		return "", false
	}
	switch {
	case isSIPRequest(b):
		return MimicrySIP, true
	case len(b) >= 27 && bytes.HasPrefix(b, []byte{0x16, 0xfe, 0xfd, 0, 0}) && b[13] == 0x01:
		return MimicryDTLS, true
	case len(b) >= 8 && b[4] == 0x21 && b[5] == 0x12 && b[6] == 0xa4 && b[7] == 0x42:
		return MimicrySTUN, true
	case len(b) >= 5 && b[0]&0xf0 == 0xc0 && b[1] == 0x00 && b[2] == 0x00 && b[3] == 0x00 && b[4] == 0x01:
		return MimicryQUIC, true
	case len(b) >= 2 && b[0] == 0x01 && b[1] == 0x00:
		return MimicryDNS, true
	}
	return "", false
}

// signatureDomains — правдоподобные имена для имитации DNS-запроса (см.
// generateDNSSignature). Домены скучные и повсеместные намеренно — CDN и API
// крупных сервисов, запрос к которым не выделяется сам по себе.
//
// Длины НАРОЧНО разные: QNAME кодируется как метки с однобайтовым префиксом
// длины плюс завершающий нулевой байт, и его размер в байтах равен
// len(domain)+2 — отсюда напрямую длина всего пакета I1 растёт вместе с
// длиной строки домена. Прежний список из 6 доменов (найдено финальным
// ревью, Important, п. 4) при иначе фиксированной ширине остальных полей
// давал всего 5 различных длин пакета (18 и edge.microsoft.com совпадали
// длиной с cdn.cloudflare.net) — гистограмма длин пакетов, открывающих
// сессию, кучкующаяся на пяти значениях, сама по себе слабая сигнатура для
// DPI. Список ниже — 14 доменов с длиной строки от 4 до 31 символа
// (t.co…images-na.ssl-images-amazon.com), то есть 14 пакетов I1 растянуты
// по значительно более широкому диапазону итоговых длин, а не сбиты в
// несколько кучек.
var signatureDomains = []string{
	"t.co", "imgur.com", "icloud.com", "dl.google.com",
	"api.github.com", "push.apple.com", "static.licdn.com",
	"fonts.gstatic.com", "cdn.cloudflare.net", "edge.microsoft.com",
	"api.apple-cloudkit.com", "content.dropboxapi.com",
	"raw.githubusercontent.com", "images-na.ssl-images-amazon.com",
}

// signatureSoftwareNames — правдоподобные значения атрибута SOFTWARE
// (RFC 5389 §15.10) настоящих клиентов WebRTC. Атрибут добавлен в
// STUN-профиль поверх раздела 5.4 спеки 2026-08-25 по прямому указанию:
// голый Binding Request без атрибутов — 20 байт, короче порога в 32 байта
// из официальной статьи Amnezia про мимикрию (сигнатура короче 32 байт —
// примета сама по себе), и вдобавок нереалистично — настоящий STUN-запрос
// клиента WebRTC почти никогда не бывает без атрибутов вовсе.
var signatureSoftwareNames = []string{
	"GStreamer 1.22.0", "PJSIP 2.13", "libwebrtc", "Pion WebRTC v3",
	"mediasoup-client", "Janus Gateway 1.1", "aiortc 1.5.0", "libnice 0.1.21",
}

// maxRandomTagLen — потолок значения N в одном теге `<r N>` (и в однотипных
// с ним `<rc N>`/`<rd N>`, здесь не используемых), который мы САМИ себе
// назначаем ради переносимости между реализациями, а не потому, что этого
// требует протокол.
//
// Проверено по эталонной реализации amneziawg-go (тег v3.1.20260814,
// device/obf.go, device/obf_rand.go): её сборщик randObf берёт длину из
// строки тега и никак её не ограничивает — `<r 1177>` эталон разбирает без
// возражений, предела в протоколе нет. Независимая реализация на Rust
// (AYastrebov/awgtun) такой предел вводит сама (её разборщик CPS отвергает
// N > AWG2_MAX_CPS_RANDOM_LEN = 1000 при разборе конфига) — это выбор её
// автора, не требование спецификации. Держаться в пределах 1000 не стоит нам
// ничего (на проводе получаются ровно те же случайные байты, только через
// несколько тегов подряд вместо одного), а конфиг с одним огромным тегом
// сторонние реализации с таким ограничением (в том числе Android-обвязка на
// основе awgtun) молча не примут. Отдельно: в самом amneziawg-go есть
// неслитая ветка feature/add-size-limitation с одним коммитом "fix: add i,j
// params size limitation" — похоже, ограничение планируют ввести и в эталон,
// но в релизе его пока нет; если оно доедет до релиза, наши конфиги переживут
// это без правок именно потому, что уже держатся в его пределах.
const maxRandomTagLen = 1000

// randTags разбивает N случайных байт на теги `<r K>`, каждый из которых не
// превышает maxRandomTagLen: несколько тегов подряд на проводе дают ровно
// такую же случайную последовательность байт, что и один большой тег
// (amneziawg-go подставляет случайные байты на каждый тег независимо) — это
// вопрос переносимости между реализациями (см. maxRandomTagLen), а не
// протокольное требование. Нужна только QUIC-профилю (там полезная нагрузка
// перевешивает 1000 байт), но сделана общей на случай, если будущий профиль
// вырастет настолько же.
func randTags(n int) string {
	var sb strings.Builder
	for n > 0 {
		chunk := n
		if chunk > maxRandomTagLen {
			chunk = maxRandomTagLen
		}
		sb.WriteString("<r ")
		sb.WriteString(strconv.Itoa(chunk))
		sb.WriteString(">")
		n -= chunk
	}
	return sb.String()
}

// CPSResult — полный набор односторонних клиентских сигнатурных пакетов I1–I5
// (с поддержкой динамических тегов, пула доменов и профиля DTLS).
type CPSResult struct {
	Profile string    `json:"profile"`
	Domain  string    `json:"domain,omitempty"`
	I1      string    `json:"i1"`
	CPS     [5]string `json:"cps"`
}

// GenerateCPS формирует мультипакетную цепочку I1–I5 через warpsignature
// с учётом выбранного профиля мимикрии, пула доменов и пользовательских доменов.
func GenerateCPS(p MimicryProfile, hostPreset, domains string) (CPSResult, error) {
	rawProfile := string(p)
	if p == MimicryQUIC {
		rawProfile = "quic_initial"
	}
	res, err := warpsignature.GenerateWithOptions(rawProfile, warpsignature.GenerateOptions{
		HostPreset: hostPreset,
		Domain:     domains,
	})
	if err != nil {
		return CPSResult{}, fmt.Errorf("%w: параметры сигнатуры: %w", ErrInvalidInput, err)
	}
	cps := [5]string{res.Packets.I1, res.Packets.I2, res.Packets.I3, res.Packets.I4, res.Packets.I5}
	extra := make(map[string]string, 5)
	for i, pkt := range cps {
		if pkt != "" {
			extra[cpsKeys[i]] = pkt
		}
	}
	if err := validateExtra(extra, maxRandomTagLen); err != nil {
		return CPSResult{}, fmt.Errorf("%w: некорректные параметры CPS", ErrInvalidInput)
	}
	outProfile := res.Profile
	if outProfile == "quic_initial" {
		outProfile = string(MimicryQUIC)
	}
	return CPSResult{
		Profile: outProfile,
		Domain:  res.Domain,
		I1:      cps[0],
		CPS:     cps,
	}, nil
}

// GenerateSignatureFor — единственная точка входа для сборки поля I1: по
// профилю выбирает сборщик ниже (спека 2026-08-25, разделы
// 5.2-5.4). Профиль, не входящий в profilePort, сюда попасть не должен —
// ValidProfile отсекает его раньше на границе HTTP, — но ошибка здесь
// возвращается честно, а не подставляет DNS по умолчанию: молчаливая
// подстановка замаскировала бы опечатку в коде, вызывающем эту функцию
// напрямую, мимо ValidProfile.
func GenerateSignatureFor(rnd io.Reader, p MimicryProfile) (string, error) {
	switch p {
	case MimicryQUIC:
		return generateQUICSignature(rnd)
	case MimicryDNS:
		return generateDNSSignature(rnd)
	case MimicrySTUN:
		return generateSTUNSignature(rnd)
	case MimicrySIP:
		return generateSIPSignature(rnd)
	case MimicryDTLS:
		return generateDTLSSignature(rnd)
	default:
		return "", fmt.Errorf("%w: неизвестный профиль мимикрии %q", ErrInvalidInput, p)
	}
}

func generateDTLSSignature(rnd io.Reader) (string, error) {
	var buf [8]byte
	if _, err := io.ReadFull(rnd, buf[:]); err != nil {
		return "", fmt.Errorf("источник случайности: %w", err)
	}
	return warpsignature.GenerateDTLSSignature(int64(binary.LittleEndian.Uint64(buf[:])))
}

// generateQUICSignature собирает клиентский Initial-пакет QUIC версии 1
// (спека 2026-08-25, раздел 5.3; структура — RFC 9000 §17.2.2).
//
// Обязательные свойства:
//   - датаграмма не короче 1200 байт: RFC 9000 §14.1 требует от клиента
//     дополнять UDP-датаграмму с Initial до 1200 байт кадрами PADDING —
//     защита от атак с усилением (amplification attack). Пакет короче —
//     аномалия сам по себе, а не деталь, на которой можно сэкономить;
//   - идентификаторы соединения (DCID/SCID) и полезная нагрузка случайны В
//     КАЖДОМ ПАКЕТЕ — через `<r N>`, то есть настоящий amneziawg-go
//     генерирует их заново на каждое рукопожатие, а не один раз при выпуске
//     конфига панелью. Постоянны только структурные байты;
//   - поле длины — QUIC varint (RFC 9000 §16), обязано совпадать с числом
//     байт, идущих после него (Packet Number + Payload, RFC 9000 §17.2) —
//     это то, что легче всего сломать и что молча превращает пакет в мусор.
func generateQUICSignature(rnd io.Reader) (string, error) {
	// 8 байт — типичная длина DCID/SCID у существующих реализаций (ngtcp2,
	// QUICHE и др.); RFC 9000 верхнего предела не задаёт. Здесь важна не
	// длина сама по себе, а её постоянство между запусками панели —
	// содержимое случайно, длина — нет.
	const dcidLen = 8
	const scidLen = 8

	// Первый байт, раскладка RFC 9000 §17.2 (не "биты 7-6 — длинный
	// заголовок, бит 5 — fixed bit", как было в комментарии здесь раньше —
	// та версия задваивала бит 6 и сдвигала тип пакета на позицию левее):
	//   бит 7 — Header Form (1 = длинный заголовок);
	//   бит 6 — Fixed Bit (RFC 9000 §17.2 требует его установленным в 1);
	//   биты 5-4 — Long Packet Type (00 = Initial, RFC 9000 §17.2.2);
	//   биты 3-2 — Reserved;
	//   биты 1-0 — длина поля Packet Number минус 1.
	//
	// Верхний полубайт (0xc = 1100) фиксирован этой раскладкой: убрать его
	// значило бы перестать быть длинным заголовком Initial. Нижний полубайт
	// — НЕ константа, а случайное число 0x0-0xf, и это не украшение: у
	// НАСТОЯЩЕГО клиента первый байт защищён header protection (RFC 9001
	// §5.4.1, для длинных заголовков — `packet[0] ^= mask[0] & 0x0f`), маска
	// зависит от ключа и nonce конкретного соединения, и на проводе
	// наблюдатель видит равномерное распределение по всем 16 значениям
	// 0xc0..0xcf от пакета к пакету, а не одно и то же число. Прежняя
	// константа 0xc3 давала ИМЕННО такое одно число в каждом пакете от
	// каждого клиента этой панели — единственное сравнение по первому байту
	// ловило бы их все разом, то есть мы своими руками создавали ту же
	// сигнатуру, от которой профили должны защищать (см. HRange выше по
	// файлу — тот же принцип: одиночное значение есть отпечаток).
	nibble, err := randRange(rnd, 0, 15)
	if err != nil {
		return "", err
	}
	firstByte := byte(0xc0 | nibble)

	// extra — PADDING поверх обязательного минимума 1200 байт. Без этого
	// слагаемого длина датаграммы была бы одной и той же константой при
	// каждом вызове — числовой отпечаток вместо байтового.
	extra, err := randRange(rnd, 0, 200)
	if err != nil {
		return "", err
	}

	// overhead — все структурные байты ДО полезной нагрузки: первый байт (1)
	// + версия (4) + длина DCID и сам DCID (1+dcidLen) + длина SCID и сам
	// SCID (1+scidLen) + нулевая длина токена (1) + varint длины (2).
	const overhead = 1 + 4 + 1 + dcidLen + 1 + scidLen + 1 + 2
	ln := 1200 - overhead + extra // всё, что идёт ПОСЛЕ поля длины: Packet Number + Payload.

	// QUIC varint, 2-байтовая форма (верхние два бита поля значения — 01,
	// RFC 9000 §16): ln обязан помещаться в оставшиеся 14 бит. При
	// overhead=26 и extra ≤ 200 максимум ln — 1374, что далеко меньше
	// потолка 16383, но граница здесь явная, а не "не может случиться":
	// расширение диапазона extra выше сломало бы её молча без проверки.
	if ln > 0x3fff {
		return "", fmt.Errorf("varint длины Initial-пакета переполнен: %d > 0x3fff", ln)
	}
	lenVarint := []byte{0x40 | byte(ln>>8), byte(ln)}

	head1 := append([]byte{firstByte, 0x00, 0x00, 0x00, 0x01}, byte(dcidLen))
	head2 := []byte{byte(scidLen)}
	// 0x00 — нулевая длина токена: у клиентского Initial без Retry токена
	// нет (RFC 9000 §17.2.2).
	head3 := append([]byte{0x00}, lenVarint...)

	// ln здесь регулярно превышает maxRandomTagLen (минимум 1174 при
	// overhead=26), поэтому полезная нагрузка режется randTags на несколько
	// тегов `<r K≤1000>` — DCID/SCID тоже проходят через randTags ради
	// единообразия, хотя при 8 байтах в разбиении не нуждаются.
	return "<b 0x" + hex.EncodeToString(head1) + ">" + randTags(dcidLen) +
		"<b 0x" + hex.EncodeToString(head2) + ">" + randTags(scidLen) +
		"<b 0x" + hex.EncodeToString(head3) + ">" + randTags(ln), nil
}

// generateDNSSignature собирает DNS-ЗАПРОС (спека 2026-08-25, раздел 5.2).
//
// Прежняя версия этой функции (см. историю файла и git log) строила ОТВЕТ —
// унаследованная ошибка рецепта приложения AmneziaVPN: пакет I1 отправляет
// КЛИЕНТ СЕРВЕРУ, а в эту сторону летят запросы, не ответы. Непрошеный
// DNS-ответ — известная примета: часть промышленных межсетевых экранов
// сопоставляет идентификаторы транзакций (DNS Query Response Matching, у
// части вендоров — "DNS guard") и отбрасывает ответы без пары запроса.
//
// `<r 2>` идёт ПЕРВЫМ: первые два байта настоящего DNS-заголовка
// (RFC 1035 §4.1.1) — transaction ID, и это не то место, которым можно
// пожертвовать ради удобства — сдвинуть его на другую позицию значило бы
// построить пакет, невалидный как DNS вообще.
func generateDNSSignature(rnd io.Reader) (string, error) {
	di, err := randRange(rnd, 0, len(signatureDomains)-1)
	if err != nil {
		return "", err
	}

	var b []byte
	b = append(b, 0x01, 0x00) // флаги: стандартный запрос, recursion desired (RFC 1035 §4.1.1).
	b = append(b, 0x00, 0x01) // QDCOUNT = 1.
	b = append(b, 0x00, 0x00) // ANCOUNT = 0 — секции ответа у запроса нет вовсе.
	b = append(b, 0x00, 0x00) // NSCOUNT = 0.
	b = append(b, 0x00, 0x00) // ARCOUNT = 0.
	for _, label := range strings.Split(signatureDomains[di], ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0x00)                   // терминатор QNAME.
	b = append(b, 0x00, 0x01, 0x00, 0x01) // QTYPE=A, QCLASS=IN.

	return randTags(2) + "<b 0x" + hex.EncodeToString(b) + ">", nil
}

// generateSTUNSignature собирает STUN Binding Request, RFC 5389 §6 (спека
// 2026-08-25, раздел 5.4, дополнено атрибутом SOFTWARE — см. ниже).
//
// Магическое печенье 0x2112a442 — фиксированная константа спецификации
// (RFC 5389 §6), менять нельзя: она добавлена в протокол ИМЕННО затем,
// чтобы отличать STUN от других протоколов на общем порту. Это намеренный
// опознавательный знак — имитация выходит убедительной, но всё, что несёт
// это печенье, однозначно объявляет себя STUN'ом, и подделывать его не
// нужно: оно само по себе часть маскировки под правильный протокол.
//
// Голый Binding Request без атрибутов — 20 байт: это короче порога в 32
// байта из официальной статьи Amnezia про мимикрию (сигнатура короче 32
// байт — примета сама по себе), и вдобавок нереалистично: настоящий STUN-
// запрос клиента WebRTC почти никогда не бывает голым заголовком. Поэтому
// добавлен атрибут SOFTWARE (тип 0x8022, RFC 5389 §15.10) со случайно
// выбранным именем библиотеки, дополненным нулями до кратности 4 байт
// (RFC 5389 §15: значения атрибутов выравниваются по границе 4 байт,
// паддинг в длину атрибута не входит). Итоговый пакет получается в районе
// 36-44 байт в зависимости от длины выбранного имени: выше порога в 32, и
// заметно короче общей рекомендации 100-500 байт для сигнатуры в целом —
// та рекомендация про сигнатуру целиком при нескольких профилях, а STUN по
// своей протокольной природе короткий: раздувать его до общей рекомендации
// значило бы имитировать протокол его же нетипичным трафиком.
//
// Поле длины сообщения (2 байта после типа) обязано равняться числу байт
// ПОСЛЕ 20-байтового заголовка — то есть всему атрибуту целиком, включая
// паддинг: RFC 5389 §6 определяет его именно так.
func generateSTUNSignature(rnd io.Reader) (string, error) {
	ni, err := randRange(rnd, 0, len(signatureSoftwareNames)-1)
	if err != nil {
		return "", err
	}
	value := []byte(signatureSoftwareNames[ni])
	pad := (4 - len(value)%4) % 4

	attr := make([]byte, 0, 4+len(value)+pad)
	attr = append(attr, 0x80, 0x22) // тип атрибута SOFTWARE, RFC 5389 §15.10.
	attr = append(attr, byte(len(value)>>8), byte(len(value)))
	attr = append(attr, value...)
	attr = append(attr, make([]byte, pad)...)

	head := make([]byte, 0, 8)
	head = append(head, 0x00, 0x01) // тип: Binding Request (RFC 5389 §6).
	head = append(head, byte(len(attr)>>8), byte(len(attr)))
	head = append(head, 0x21, 0x12, 0xa4, 0x42) // магическое печенье, менять нельзя (см. комментарий функции).

	return "<b 0x" + hex.EncodeToString(head) + ">" + randTags(12) + "<b 0x" + hex.EncodeToString(attr) + ">", nil
}

// generateSIPSignature encodes an experimental UDP OPTIONS datagram as CPS.
// RFC 3261 sections 8.1.1 and 11 define the request and its required headers.
func generateSIPSignature(rnd io.Reader) (string, error) {
	var id [8]byte
	if _, err := io.ReadFull(rnd, id[:]); err != nil {
		return "", fmt.Errorf("SIP Call-ID: %w", err)
	}
	literal := func(s string) string { return "<b 0x" + hex.EncodeToString([]byte(s)) + ">" }
	return literal("OPTIONS sip:service@example.com SIP/2.0\r\n"+
		"Via: SIP/2.0/UDP client.example.com;branch=z9hG4bK") +
		"<rd 12>" +
		literal(";rport\r\nMax-Forwards: 70\r\n"+
			"From: <sip:client@example.com>;tag=") +
		"<rd 10>" +
		literal("\r\nTo: <sip:service@example.com>\r\nCall-ID: "+hex.EncodeToString(id[:])+"-") +
		"<rd 12>" +
		literal("@client.example.com\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"), nil
}

func isSIPRequest(b []byte) bool {
	request, headers, ok := bytes.Cut(b, []byte("\r\n"))
	return ok && (bytes.HasPrefix(request, []byte("OPTIONS sip:")) ||
		bytes.HasPrefix(request, []byte("REGISTER sip:"))) &&
		bytes.HasSuffix(request, []byte(" SIP/2.0")) &&
		bytes.HasPrefix(headers, []byte("Via: SIP/2.0/UDP "))
}
