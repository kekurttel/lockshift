require 'digest'

def etag_for(body)
  Digest::MD5.hexdigest(body)
end
