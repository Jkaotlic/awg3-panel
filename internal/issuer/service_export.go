package issuer

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Jkaotlic/awg3-panel/internal/store"
	"github.com/Jkaotlic/awg3-panel/internal/wgconf"
)

// ConfigFor проверяет соответствие файла устройству и собирает профиль заново.
func (s *Service) ConfigFor(id string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.configFor(id, false)
}

// configFor собирает клиентский конфиг заново при каждом обращении: из
// приватного ключа, живого [Interface] сервера, оверрайдов пира и умолчаний
// интерфейса. Файла, который мог бы устареть, больше нет (раздел 5.2 спеки,
// задача 5) — раньше .conf собирался один раз при Add и лежал в
// Storage.ClientConfigs, и правка обфускации/DNS/маршрутов молча делала
// выданные файлы негодными без единого способа об этом узнать.
//
// БЕЗ захвата мьютекса: sync.Mutex не реентрантен, а QRFor обязан взять
// мьютекс на всю свою работу и при этом переиспользовать эту логику.
// Вызывать только под s.mu.
func (s *Service) configFor(id string, withoutCPS bool) (string, string, error) {
	p, cp, err := s.clientParamsFor(id)
	if err != nil {
		return "", "", err
	}
	name := store.Slug(p.Name)
	if withoutCPS {
		for key := range cp.Extra {
			if isIKey(key) {
				delete(cp.Extra, key)
			}
		}
		name += "-no-cps"
	}
	body, err := RenderClientConfig(cp)
	if err != nil {
		return "", "", err
	}
	return name + ".conf", body, nil
}

// clientParamsFor собирает параметры клиентского конфига пира — общая часть
// configFor и vpnURIFor (одни и те же значения обязаны попасть и в .conf, и
// в vpn://). Вызывать только под s.mu.
func (s *Service) clientParamsFor(id string) (store.Peer, ClientParams, error) {
	guard, err := s.beginRead()
	if err != nil {
		return store.Peer{}, ClientParams{}, err
	}
	defer guard.close()

	raw, c, _, p, err := s.resolvePeer(id)
	if err != nil {
		return store.Peer{}, ClientParams{}, err
	}
	cp, err := s.clientParamsFromPeer(raw, c, p)
	if err != nil {
		return store.Peer{}, ClientParams{}, err
	}
	if err := guard.validate(); err != nil {
		return store.Peer{}, ClientParams{}, err
	}
	return p, cp, nil
}

func (s *Service) clientParamsFromPeer(raw string, c *wgconf.Config, p store.Peer) (ClientParams, error) {
	if _, err := normalizeAddress(p.Address); err != nil {
		return ClientParams{}, fmt.Errorf("%w: нет однозначного адреса для выдачи", ErrInvalidInput)
	}
	live, err := s.applier.Snapshot()
	if err != nil {
		return ClientParams{}, err
	}
	if err := assertFileMatchesDevice(live.Device, raw); err != nil {
		return ClientParams{}, err
	}
	configured, err := configuredPeers(raw)
	if err != nil {
		return ClientParams{}, err
	}
	if key, reason := peerDiff(configured, live.Peers); reason != "" {
		return ClientParams{}, fmt.Errorf("%w: пир %s: %s", ErrStateConflict, shortKey(key), reason)
	}

	priv, err := s.privateKey(p)
	if err != nil {
		return ClientParams{}, err
	}
	obf, err := ExtractObfuscation(c.Interface)
	if err != nil {
		return ClientParams{}, err
	}
	serverPub, err := s.r.PubKey(c.Interface.Get("PrivateKey"))
	if err != nil {
		return ClientParams{}, err
	}
	// PSK живёт в конфиге, пока пир включён, и в peers.json — пока выключен.
	psk := p.PresharedKey
	if sec, ok := wgconf.FindPeer(c, p.PublicKey); ok {
		psk = sec.Get("PresharedKey")
	}
	d, seeded := s.readDefaultsWithOrigin(false)
	e := Effective(d, p.Overrides, c.Interface.Get("MTU"))
	source := s.personalizeI1(&e, p.Overrides, d, seeded, p.ID, p.PublicKey)
	return ClientParams{
		mimicrySource: source,
		PrivateKey:    priv, Address: p.Address, ServerPublicKey: serverPub, PresharedKey: psk,
		Endpoint: e.Endpoint, AllowedIPs: e.AllowedIPs, Keepalive: e.Keepalive,
		DNS: e.DNS, MTU: e.MTU, Obfuscation: obf,
		Jc: e.Jc, Jmin: e.Jmin, Jmax: e.Jmax, Extra: e.Extra,
	}, nil
}

// VPNURIFor — ссылка импорта AmneziaVPN для пира (спека 2026-10-29,
// раздел 6), собранная из тех же параметров, что и .conf.
func (s *Service) VPNURIFor(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vpnURIFor(id)
}

func (s *Service) vpnURIFor(id string) (string, error) {
	p, cp, err := s.clientParamsFor(id)
	if err != nil {
		return "", err
	}
	return RenderVPNURI(cp, p.Name)
}

// VPNQRFor — QR со ссылкой vpn://: AmneziaVPN сканирует его целиком.
func (s *Service) VPNQRFor(id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	uri, err := s.vpnURIFor(id)
	if err != nil {
		return nil, err
	}
	return QRPNG(uri)
}

// privateKey reads either the current key or its verified legacy profile.
func (s *Service) privateKey(p store.Peer) (string, error) {
	priv, err := s.keys.Get(p.ID)
	if err == nil || !errors.Is(err, ErrNoPrivateKey) {
		return priv, err
	}
	if p.Slug == "" {
		return "", fmt.Errorf("%w: пир %s заведён вручную до установки панели — выпустите нового пира, если конфиг нужен", ErrNoPrivateKey, p.ID)
	}
	dir := s.iface.Storage.ClientConfigs
	if dir == "" || p.Slug != filepath.Base(p.Slug) || strings.ContainsAny(p.Slug, `/\`) {
		return "", ErrNoPrivateKey
	}
	priv, err = readLegacyKey(s.r, p.ID, filepath.Join(dir, p.Slug+".conf"), p.PublicKey)
	if err != nil {
		return "", ErrNoPrivateKey
	}
	return priv, nil
}

func (s *Service) QRFor(id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Именно configFor, а не ConfigFor: вторая взяла бы тот же нереентрантный
	// мьютекс повторно и намертво заблокировала бы вызывающего.
	_, body, err := s.configFor(id, false)
	if err != nil {
		return nil, err
	}
	return QRPNG(body)
}
