// Package issuer выпускает клиентские конфиги и применяет изменения к
// серверному конфигу с соблюдением инварианта раздела 6 спеки.
package issuer

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// HostIP возвращает адрес без маски.
func HostIP(s string) string {
	if i := strings.IndexByte(s, '/'); i >= 0 {
		return s[:i]
	}
	return s
}

func firstIPv4Prefix(serverAddr string) (netip.Prefix, error) {
	for _, part := range strings.Split(serverAddr, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(part)
		if err == nil && pfx.Addr().Is4() {
			return pfx, nil
		}
	}
	if strings.TrimSpace(serverAddr) != "" {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(serverAddr)); err == nil && !pfx.Addr().Is4() {
			return netip.Prefix{}, fmt.Errorf("Address сервера %q: поддерживается только IPv4", serverAddr)
		}
	}
	return netip.Prefix{}, fmt.Errorf("Address сервера %q не разбирается", serverAddr)
}

// AllocateAddress выбирает наименьший свободный адрес в подсети сервера.
//
// Занятыми считаются адрес самого сервера и всё, что перечислено в used
// (AllowedIPs живых пиров и адреса отключённых пиров из peers.json).
// Элементы used могут быть склеены запятыми (AllowedIPs пира); функция
// разбивает каждый элемент и помечает каждый адрес/подсеть занятыми.
// Сетевой и широковещательный адреса не выдаются. Исчерпание пула —
// явная ошибка, а не молчаливое переиспользование чужого адреса (7.4 спеки).
func AllocateAddress(serverAddr string, used []string) (string, error) {
	pfx, err := firstIPv4Prefix(serverAddr)
	if err != nil {
		return "", err
	}
	network := pfx.Masked()
	taken := map[netip.Addr]bool{pfx.Addr(): true}
	var takenPrefixes []netip.Prefix
	for _, u := range used {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		// Разбиваем по запятой, так как used может содержать склеенные AllowedIPs
		for _, part := range strings.Split(u, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.Contains(part, "/") {
				if sub, err := netip.ParsePrefix(part); err == nil && sub.Addr().Is4() && sub.Bits() < 32 {
					subNet := sub.Masked()
					if subNet.Overlaps(network) && subNet.Bits() > network.Bits() {
						takenPrefixes = append(takenPrefixes, subNet)
					}
					continue
				}
			}
			a, err := netip.ParseAddr(HostIP(part))
			if err != nil {
				// Чужие сети (CIDR) и иностранные адреса не помечаются как занятые.
				// Если адрес собственной подсети не разбирается — это может быть
				// опечатка в конфиге; игнорируем осознанно.
				continue
			}
			taken[a] = true
		}
	}
	bits := pfx.Bits()
	if bits > 30 {
		return "", fmt.Errorf("подсеть /%d слишком мала: свободных адресов нет", bits)
	}
	if bits <= 8 {
		return "", fmt.Errorf("подсеть /%d слишком велика: минимум /9 для туннеля", bits)
	}
	// Первый хост = сеть + 1, последний = широковещательный - 1.
	total := uint32(1) << uint(32-bits)
	base := network.Addr()
	for i := uint32(1); i < total-1; i++ {
		cand := addOffset(base, i)
		if taken[cand] || slices.ContainsFunc(takenPrefixes, func(tp netip.Prefix) bool { return tp.Contains(cand) }) {
			continue
		}
		return cand.String() + "/32", nil
	}
	// ErrInvalidInput, а не внутренняя ошибка: исчерпание пула — состояние,
	// которое оператор может исправить сам (удалить неиспользуемого пира,
	// расширить подсеть), и он обязан прочитать причину, а не «внутреннюю
	// ошибку». Остальные ошибки этой функции (неразбираемый или заведомо
	// негодный Address сервера) — именно поломка конфигурации сервера и
	// остаются внутренними.
	return "", fmt.Errorf("%w: в подсети %s не осталось свободных адресов", ErrInvalidInput, pfx)
}

func addOffset(a netip.Addr, n uint32) netip.Addr {
	b := a.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v += n
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}
