require 'net/https'
http = Net::HTTP.new('example.invalid', 443)
http.verify_mode = OpenSSL::SSL::VERIFY_PEER
known_modes = [OpenSSL::SSL::VERIFY_NONE, OpenSSL::SSL::VERIFY_PEER]
