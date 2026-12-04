package dnsclient

import (
	"bufio"
	"net"
	"os"
	"strings"
)

func DefaultFallbackResolvers() []string {
	return []string{"1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53"}
}

func SystemResolvers() []string {
	if env := strings.TrimSpace(os.Getenv("DNSBLOG_RESOLVER")); env != "" {
		var out []string
		for _, part := range strings.Split(env, ",") {
			if addr := NormalizeResolverAddr(part); addr != "" {
				out = append(out, addr)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if fromConf := parseResolvConf("/etc/resolv.conf"); len(fromConf) > 0 {
		return fromConf
	}
	return DefaultFallbackResolvers()
}

func parseResolvConf(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var resolvers []string
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr := NormalizeResolverAddr(fields[1])
		if addr != "" && !seen[addr] {
			seen[addr] = true
			resolvers = append(resolvers, addr)
		}
	}
	return resolvers
}

func NormalizeResolverAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	ip := net.ParseIP(strings.Trim(s, "[]"))
	if ip != nil {
		return net.JoinHostPort(ip.String(), "53")
	}
	return net.JoinHostPort(s, "53")
}
