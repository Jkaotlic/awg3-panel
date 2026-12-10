package issuer

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/Jkaotlic/awg3-panel/internal/store"
	"github.com/Jkaotlic/awg3-panel/internal/wgconf"
)

// readConf разбирает серверный конфиг с диска.
func (s *Service) readConf() (string, *wgconf.Config, error) {
	b, err := os.ReadFile(s.iface.Config)
	if err != nil {
		return "", nil, fmt.Errorf("чтение %s: %w", s.iface.Config, err)
	}
	c, err := wgconf.Parse(string(b))
	if err != nil {
		return "", nil, fmt.Errorf("разбор %s: %w", s.iface.Config, err)
	}
	return string(b), c, nil
}

func (s *Service) resolvedState(raw string, c *wgconf.Config) (*store.State, error) {
	st, err := store.Load(s.iface.Storage.State)
	if err != nil {
		return nil, err
	}

	addrOf := map[string]string{}
	nameOf := map[string]string{}
	var pubs []string
	for _, p := range c.Peers {
		pub := p.Get("PublicKey")
		pubs = append(pubs, pub)
		assigned := ""
		if previous, ok := st.ByPublicKey(pub); ok {
			assigned = previous.AssignedAddress
		}
		addrOf[pub], _ = primaryHost(c.Interface.Get("Address"), p.AllowedIPEntries(), assigned)
		// Имя берётся из ЛЮБОГО комментария блока, а не только из своего
		// «# awg3panel: <имя>» (wgconf.PeerName). Прежний разбор узнавал
		// ровно те имена, которые панель написала сама, — то есть пиру,
		// заведённому руками до её установки, имя не доставалось никогда,
		// и он показывался как «peer-<12 hex>». Цена этого выяснилась на
		// боевом awg3: удаление подтверждается вводом имени символ в
		// символ, поэтому пять пиров из шести оказались практически неудаляемыми.
		if n := wgconf.PeerName(p, raw); n != "" {
			nameOf[pub] = n
		}
	}
	st.Reconcile(pubs, func(pub string) string { return addrOf[pub] })
	// Имя из комментария имеет приоритет над сгенерированным peer-<id>,
	// но не затирает имя, заданное пользователем через панель.
	for i := range st.Peers {
		p := &st.Peers[i]
		if addr, ok := addrOf[p.PublicKey]; ok {
			p.Address = addr
			p.SavedRoutes = nil
			p.SavedEndpoint = ""
			p.SavedKeepalive = ""
		}
		if n, ok := nameOf[p.PublicKey]; ok && strings.HasPrefix(p.Name, "peer-") {
			p.Name = n
		}
	}

	return st, nil
}

// addrLess сравнивает адреса численно, чтобы 10.11.0.10 шёл после 10.11.0.9,
// а не между .1 и .2, как при строковой сортировке.
//
// Порядок обязан быть тотальным — sort.Slice требует строгий слабый
// порядок и при его нарушении не паникует, а молча даёт неопределённый
// результат. Прежняя версия сравнивала ЦЕЛИКОМ строково, если хотя бы один
// из двух адресов не разбирался, и это ловило цикл: A="10.11.0.9"
// (разбирается) < B="10.11.0.10" (разбирается) — численно, но B < C и
// C < A для неразбираемого C — строково (ревью Task 10, Finding 1).
// addrOf[pub] в loadState может быть пустой строкой (у пира в конфиге нет
// AllowedIPs) — она тоже не разбирается, так что триггер реален, а не
// гипотетический.
//
// Разбиение по случаям: оба разбираются → численно; ровно один не
// разбирается → он идёт ПОСЛЕ разбираемого, с какой бы стороны вызова ни
// оказался; оба не разбираются → строковый тай-брейк. Это тотальный
// порядок: иррефлексивность, асимметрия и транзитивность проверены на
// разбираемых и неразбираемых адресах в TestAddrLess* (service_internal_test.go).
func addrLess(a, b string) bool {
	ia, ea := netip.ParseAddr(HostIP(a))
	ib, eb := netip.ParseAddr(HostIP(b))
	switch {
	case ea == nil && eb == nil:
		return ia.Less(ib)
	case ea == nil:
		return true // a разбирается, b — нет: разбираемые всегда раньше
	case eb == nil:
		return false // a не разбирается, b разбирается: a идёт позже
	default:
		return a < b // оба не разбираются — строковый тай-брейк
	}
}

// sameHost сравнивает два адреса по ХОСТОВОЙ части, игнорируя маску:
// "10.11.0.4/32" и "10.11.0.4/24" — один и тот же адрес, и второй занимает
// его ничуть не меньше первого. Если хотя бы один из двух не разбирается как
// IP, сравнение падает обратно на строковое равенство — так неразбираемый
// мусор в конфиге не начинает молча совпадать со всем подряд.
func sameHost(a, b string) bool {
	ha := HostIP(strings.TrimSpace(a))
	hb := HostIP(strings.TrimSpace(b))
	ipa, ea := netip.ParseAddr(ha)
	ipb, eb := netip.ParseAddr(hb)
	if ea == nil && eb == nil {
		return ipa == ipb
	}
	return ha != "" && ha == hb
}

func routeConflictsWithAddr(route, addr string, pool netip.Prefix) bool {
	if sameHost(route, addr) {
		return true
	}
	want, err := netip.ParsePrefix(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	sub, err := netip.ParsePrefix(strings.TrimSpace(route))
	if err != nil || !sub.Addr().Is4() || sub.Bits() >= 32 {
		return false
	}
	subNet := sub.Masked()
	return subNet.Overlaps(pool.Masked()) && subNet.Bits() > pool.Bits() && subNet.Contains(want.Addr())
}

// peerHoldingAddress возвращает секцию первого пира конфига, чьи AllowedIPs
// содержат адрес addr. AllowedIPs разбивается по запятой: пир вправе нести
// несколько префиксов, и адрес, спрятанный вторым в списке, занят ровно так
// же, как единственный.
func peerHoldingAddress(c *wgconf.Config, addr string) (*wgconf.Section, bool) {
	if strings.TrimSpace(addr) == "" {
		return nil, false
	}
	pool, poolErr := firstIPv4Prefix(c.Interface.Get("Address"))
	for _, sec := range c.Peers {
		for _, part := range sec.AllowedIPEntries() {
			if poolErr == nil && routeConflictsWithAddr(part, addr, pool) {
				return sec, true
			}
			if sameHost(part, addr) {
				return sec, true
			}
		}
	}
	return nil, false
}

// usedAddresses собирает все занятые адреса: живые пиры плюс отключённые,
// чьи адреса обязаны остаться зарезервированными до включения обратно.
func usedAddresses(c *wgconf.Config, st *store.State) []string {
	var used []string
	for _, p := range c.Peers {
		used = append(used, p.AllowedIPEntries()...)
	}
	for _, p := range st.Peers {
		if !p.Enabled {
			used = append(used, savedRoutes(p)...)
		}
	}
	return used
}

// normalizeAddress приводит адрес пира к виду "IP/32". Оператор вправе
// написать и "10.11.0.7", и "10.11.0.7/32" — в серверном конфиге это одна и
// та же строка AllowedIPs, и различие форм привело бы к тому, что usedAddresses
// не узнаёт занятый адрес в другой записи.
func normalizeAddress(s string) (string, error) {
	v := strings.TrimSpace(s)
	if v == "" {
		return "", fmt.Errorf("%w: адрес пуст", ErrInvalidInput)
	}
	if !strings.Contains(v, "/") {
		v += "/32"
	}
	pfx, err := netip.ParsePrefix(v)
	if err != nil {
		return "", fmt.Errorf("%w: адрес %q не разбирается: %v", ErrInvalidInput, s, err)
	}
	if !pfx.Addr().Is4() || pfx.Bits() != 32 {
		return "", fmt.Errorf("%w: адрес пира должен быть одиночным IPv4 вида 10.11.0.7/32", ErrInvalidInput)
	}
	return pfx.String(), nil
}

// checkAddressFree проверяет, что адрес лежит в подсети сервера и не занят
// кем-то, кроме самого пира selfID.
// savedRoutes also accepts pre-upgrade records with comma-separated routes in Address.
func savedRoutes(p store.Peer) []string {
	if len(p.SavedRoutes) > 0 {
		return slices.Clone(p.SavedRoutes)
	}
	if p.Address == "" {
		return nil
	}
	parts := strings.Split(p.Address, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}
func usableHost(pool netip.Prefix, ip netip.Addr) bool {
	return ip.Is4() && pool.Contains(ip) && ip != pool.Addr() && ip != pool.Masked().Addr() && pool.Contains(ip.Next())
}

// primaryHost accepts an explicit assignment or one unique usable pool host. Old
// metadata derived from Reconcile cannot disambiguate multiple routes.
func primaryHost(server string, routes []string, assigned string) (string, error) {
	pool, err := firstIPv4Prefix(server)
	if err != nil {
		return "", ErrInvalidInput
	}
	primary := ""
	for _, v := range routes {
		h, e := normalizeAddress(v)
		if e != nil || (assigned != "" && h != assigned) {
			continue
		}
		a, _ := netip.ParsePrefix(h)
		ip := a.Addr()
		if !usableHost(pool, ip) {
			continue
		}
		if primary != "" {
			return "", ErrInvalidInput
		}
		primary = h
	}
	if primary == "" {
		return "", ErrInvalidInput
	}
	return primary, nil
}

func checkAddressFree(c *wgconf.Config, st *store.State, selfID, addr string) error {
	serverAddr := c.Interface.Get("Address")
	net, err := firstIPv4Prefix(serverAddr)
	if err != nil {
		return err
	}
	want, _ := netip.ParsePrefix(addr) // уже нормализован
	if !net.Contains(want.Addr()) {
		return fmt.Errorf("%w: адрес %s вне подсети сервера %s", ErrInvalidInput, addr, net)
	}
	if !usableHost(net, want.Addr()) {
		return fmt.Errorf("%w: адрес %s зарезервирован", ErrInvalidInput, addr)
	}
	for _, p := range st.Peers {
		if p.ID == selfID {
			continue
		}
		if !p.Enabled {
			for _, route := range savedRoutes(p) {
				if routeConflictsWithAddr(route, addr, net) {
					return fmt.Errorf("%w: адрес %s уже занят отключённым пиром", ErrInvalidInput, addr)
				}
			}
		}
		if p.Address == addr {
			return fmt.Errorf("%w: адрес %s уже занят пиром %q", ErrInvalidInput, addr, p.Name)
		}
	}
	if sec, ok := peerHoldingAddress(c, addr); ok {
		if pub := sec.Get("PublicKey"); pub != "" {
			if own, found := st.Get(selfID); !found || own.PublicKey != pub {
				return fmt.Errorf("%w: адрес %s занят пиром в серверном конфиге", ErrInvalidInput, addr)
			}
		}
	}
	return nil
}
