require 'jwt'
JWT.decode token, verification_key, false, { algorithm: 'RS256' }
