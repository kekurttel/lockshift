require 'openssl'

def create_dsa
  OpenSSL::PKey::DSA.new(1024)
end
