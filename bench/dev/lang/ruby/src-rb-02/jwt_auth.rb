require 'jwt'

def issue_token(payload, rsa_private)
  JWT.encode(payload, rsa_private, 'RS256')
end
