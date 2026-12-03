require 'digest'

def direct_password_hash(user, phrase)
  user.set_password(Digest::MD5.hexdigest(phrase)) # finding
end

def digest_object_password_hash(user, phrase)
  digest = Digest::MD5.new
  digest.update(phrase)
  digest << fixed_salt
  digest_hex = digest.hexdigest
  user.set_password(digest_hex) # finding
end

def cache_checksum(value)
  Digest::MD5.hexdigest(value)
end

def content_identifier(value)
  OpenSSL::Digest::MD5.hexdigest(value)
end

def modern_password_hash(user, phrase)
  user.set_password(Digest::SHA256.hexdigest(phrase))
end
