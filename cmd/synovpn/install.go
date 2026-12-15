package main

import (
	"fmt"
	"net"
	"net/netip"
	"os/user"

	"synovpn/internal/config"
)

// Check administrator edits too, before persisting a new DSM configuration.
func validateInstall(c config.Config) error {
	for _, name := range c.AllowedGroups {
		if _, err := user.LookupGroup(name); err != nil {
			return fmt.Errorf("无法读取 DSM 用户组 %q: %w", name, err)
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return fmt.Errorf("读取本机网段失败: %w", err)
	}
	pool, err := netip.ParsePrefix(c.Pool)
	if err != nil {
		return err
	}
	return checkPool(pool, addrs)
}

func checkPool(pool netip.Prefix, addrs []net.Addr) error {
	for _, addr := range addrs {
		subnet, err := netip.ParsePrefix(addr.String())
		if err == nil && subnet.Overlaps(pool) {
			return fmt.Errorf("VPN 地址池 %s 与本机网段 %s 冲突", pool, subnet.Masked())
		}
	}
	return nil
}
