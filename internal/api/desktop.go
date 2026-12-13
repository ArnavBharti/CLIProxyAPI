package api

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/localpolicy"
)

func (s *Server) desktopGuard(port int) gin.HandlerFunc {
	host := fmt.Sprintf("127.0.0.1:%d", port)
	return func(c *gin.Context) {
		req := c.Request
		peer, _, err := net.SplitHostPort(req.RemoteAddr)
		origin := req.Header.Get("Origin")
		site := req.Header.Get("Sec-Fetch-Site")
		if err != nil || !net.ParseIP(peer).IsLoopback() || req.Host != host ||
			(origin != "" && origin != "http://"+host) || (site != "" && site != "same-origin" && site != "none") ||
			len(req.Header.Values("Origin")) > 1 || req.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("Cache-Control", "no-store")
		c.Header("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob:; connect-src 'self'; worker-src 'self' blob:; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'")
		if !localpolicy.ConsoleAllowed(req.Method, req.URL.Path) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Local console is read-only"})
			return
		}
		cfg := s.getConfig()
		if cfg == nil || len(cfg.APIKeys) == 0 {
			c.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}
		for _, key := range cfg.APIKeys {
			if len(strings.TrimSpace(key)) < 32 {
				c.AbortWithStatus(http.StatusServiceUnavailable)
				return
			}
		}
		c.Next()
	}
}
