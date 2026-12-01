require 'jwt'
JWT.decode(token, verification_key, true, { algorithm: 'RS256' })
inspect_token.decode(token, verification_key, false)
