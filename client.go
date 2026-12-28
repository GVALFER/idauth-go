package idauth

import (
	"net/netip"
	"strings"
)

type Client struct {
	Agent    string `json:"agent"`
	IP       string `json:"ip"`
	Platform string `json:"platform"`
}

func (c Client) Normalize() Client {
	ip := strings.TrimSpace(c.IP)
	if strings.HasPrefix(ip, "[") && strings.HasSuffix(ip, "]") {
		ip = ip[1 : len(ip)-1]
	}
	c.IP = ""
	if addr, err := netip.ParseAddr(ip); err == nil && addr.Zone() == "" {
		c.IP = addr.Unmap().String()
		if c.IP == "::1" {
			c.IP = "127.0.0.1"
		}
	}
	platform := []rune(strings.TrimSpace(strings.Trim(c.Platform, `"`)))
	c.Platform = string(platform[:min(len(platform), 255)])
	return c
}

// Matches compares normalized client fields. A required field must be present on both clients.
func (c Client) Matches(stored Client, fields []string) bool {
	for _, field := range fields {
		switch field {
		case "agent":
			if c.Agent == "" || c.Agent != stored.Agent {
				return false
			}
		case "ip":
			if c.IP == "" || c.IP != stored.IP {
				return false
			}
		case "platform":
			if c.Platform == "" || c.Platform != stored.Platform {
				return false
			}
		default:
			return false
		}
	}
	return true
}
