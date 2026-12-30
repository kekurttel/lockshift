# DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
require "openssl"

def build_mailer_ssl_context
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.ecdh_curves = "prime256v1"
  ctx
end

def generate_report_key
  OpenSSL::PKey::RSA.generate(2048)
end
