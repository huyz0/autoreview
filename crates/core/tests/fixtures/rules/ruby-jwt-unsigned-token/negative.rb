require 'jwt'
JWT.encode(claims, signing_key, 'RS256')
test_token.encode(claims, nil, 'none')
