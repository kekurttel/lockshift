package rehearse

// TelemetrySnippets returns production-safe, PII-free TLS group logging snippets
// per spec/09-rehearsal.md §6.
func TelemetrySnippets() []TelemetrySnippet {
	return []TelemetrySnippet{
		{
			Server: "nginx",
			Title:  "nginx log_format tls_pqc (Debian 13 / OpenSSL 3.5+)",
			Snippet: `log_format tls_pqc '$time_iso8601 tls=$ssl_protocol curve=$ssl_curve '
                   'offered=$ssl_curves cipher=$ssl_cipher status=$status';
access_log /var/log/nginx/tls-groups.log tls_pqc buffer=32k flush=5s;`,
			AggregateSh: `grep -Ec 'curve=(X25519MLKEM768|0x11ec)' /var/log/nginx/tls-groups.log`,
			Notes:       "On Debian 13 nginx 1.26.3 + OpenSSL 3.5.10, $ssl_curve logs hex 0x11ec instead of X25519MLKEM768. Never log $remote_addr, tokens, or session IDs. Also monitor error.log for SSL_do_handshake() failed / no suitable key share because HTTP access logs miss failed TLS handshakes.",
		},
		{
			Server: "haproxy",
			Title:  "HAProxy append-only log-format fields",
			Snippet: `# Append these fields to your existing log-format (do NOT replace it):
#   tls=%[ssl_fc_protocol] curve=%[ssl_fc_curve] resumed=%[ssl_fc_is_resumed]`,
			Notes: "Verify ssl_fc_curve with haproxy -vv and haproxy -c. Do NOT use nonexistent ssl_fc_supported_groups_bin. Pair with show stat ssl_failed_handshake counters.",
		},
		{
			Server: "apache",
			Title:  "Apache httpd (mod_ssl) honest limitation",
			Snippet: `LogFormat "%{%Y-%m-%dT%H:%M:%S%z}t tls=%{SSL_PROTOCOL}x cipher=%{SSL_CIPHER}x status=%>s" tls_pqc
CustomLog /var/log/apache2/tls-groups.log tls_pqc
# Stock mod_ssl does NOT expose negotiated TLS 1.3 group variables
# (SSL_SHARED_GROUP does not exist). Use front-edge proxy logs, passive pcap,
# or lockshift prove probes to observe negotiated hybrid groups.`,
			Notes: "Stock mod_ssl exposes TLS version and cipher suite only; it cannot log the negotiated TLS 1.3 key-exchange group.",
		},
		{
			Server: "envoy",
			Title:  "Envoy JSON access log + Prometheus stats",
			Snippet: `access_log:
  - name: envoy.access_loggers.file
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
      path: /var/log/envoy/tls-groups.log
      log_format:
        json_format:
          time: "%START_TIME%"
          tls: "%DOWNSTREAM_TLS_VERSION%"
          cipher: "%DOWNSTREAM_TLS_CIPHER%"
          # Check Envoy version docs for negotiated group formatter;
          # do NOT log %DOWNSTREAM_TLS_SESSION_ID%.
          status: "%RESPONSE_CODE%"`,
			Notes: "Pair with Prometheus /stats/prometheus counters: listener.*.ssl.handshakes, listener.*.ssl.connection_error, listener.*.ssl.handshake_timeout, listener.*.ssl.ciphers.*, and listener.*.ssl.versions.*.",
		},
	}
}
