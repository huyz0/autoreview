require 'jwt'

def signs_with_literal_key
  JWT.encode(payload, 'fixture-only-key-canary-one', 'HS256') # finding
end

def signs_with_local_key
  local_key = 'fixture-only-key-canary-two'
  JWT.encode(payload, local_key, 'HS512') # finding
end

def verifies_with_local_key(token)
  local_key = 'fixture-only-key-canary-three'
  JWT.decode(token, local_key, true, { algorithm: 'HS256' }) # finding
end

def verifies_with_single_allowed_hmac(token)
  local_key = 'fixture-only-key-canary-four'
  JWT.decode(token, local_key, true, { algorithms: ['HS512'] }) # finding
end
