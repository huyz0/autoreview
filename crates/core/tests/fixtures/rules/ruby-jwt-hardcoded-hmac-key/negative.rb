require 'jwt'

def runtime_key(payload, key)
  JWT.encode(payload, key, 'HS256')
end

def other_algorithm(payload)
  JWT.encode(payload, 'illustrative-value', 'RS256')
end

def decode_without_verification(token)
  JWT.decode(token, 'illustrative-value', false, { algorithm: 'HS256' })
end

def decode_with_dynamic_algorithm(token, algorithm)
  JWT.decode(token, 'illustrative-value', true, { algorithm: algorithm })
end

def key_outside_jwt_use
  local_key = 'illustrative-value'
  local_key
end

def unrelated_receiver(payload)
  OtherJWT.encode(payload, 'illustrative-value', 'HS256')
end

def nested_algorithm_option(token)
  JWT.decode(token, 'illustrative-value', true,
             { verification: { algorithm: 'HS256' } })
end

def spread_after_hmac_option(token, extra_options)
  JWT.decode(token, 'illustrative-value', true,
             { algorithm: 'HS256', **extra_options })
end

def spread_before_hmac_option(token, extra_options)
  JWT.decode(token, 'illustrative-value', true,
             { **extra_options, algorithm: 'HS256' })
end

def duplicate_algorithm_options(token)
  JWT.decode(token, 'illustrative-value', true,
             { algorithm: 'HS256', algorithm: 'RS256' })
end

def conflicting_algorithm_spellings(token)
  JWT.decode(token, 'illustrative-value', true,
             { 'algorithm' => 'HS256', algorithm: 'RS256' })
end

def both_allowed_algorithm_options(token)
  JWT.decode(token, 'illustrative-value', true,
             { algorithm: 'HS256', algorithms: ['RS256'] })
end

def multiple_allowed_algorithms(token)
  JWT.decode(token, 'illustrative-value', true,
             { algorithms: ['HS256', 'RS256'] })
end

def computed_key_may_override(token, option_name)
  JWT.decode(token, 'illustrative-value', true,
             { option_name => 'RS256', algorithm: 'HS256' })
end
