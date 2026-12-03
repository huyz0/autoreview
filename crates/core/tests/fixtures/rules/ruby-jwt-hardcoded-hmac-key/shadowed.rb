require 'jwt'

JWT = Object.new

def local_constant(payload)
  JWT.encode(payload, 'illustrative-value', 'HS256')
end
