require 'openssl'

def make_key(bits)
  OpenSSL::PKey::RSA.generate(bits)
end
