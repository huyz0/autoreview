require "jwt"
::JWT.encode(claims, nil, "none", headers)
