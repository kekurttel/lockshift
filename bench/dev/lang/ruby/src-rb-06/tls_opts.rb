require 'openssl'

def build_tls_ctx
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.min_version = OpenSSL::SSL::TLS1_1_VERSION
  ctx.ecdh_curves = 'X25519:P-256'
  ctx
end
