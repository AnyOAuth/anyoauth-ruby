require 'json'
require 'uri'
require 'net/http'
require 'openssl'
require 'securerandom'
require 'base64'
require 'digest'

module AnyOAuth
  DESCRIPTORS = JSON.parse('{"schemas":{"LoginSessionRequest":{"type":"object","additionalProperties":false,"required":["client_id","client_secret","session_key","provider","redirect_uri"],"properties":{"client_id":{"type":"string","minLength":1,"maxLength":100},"client_secret":{"type":"string","minLength":1,"maxLength":200},"session_key":{"type":"string","pattern":"^[A-Za-z0-9_-]{43}$"},"provider":{"$ref":"#/components/schemas/Provider"},"redirect_uri":{"$ref":"#/components/schemas/RedirectUri"}}},"LoginSessionResponse":{"type":"object","required":["authorization_url","expires_in"],"properties":{"authorization_url":{"$ref":"#/components/schemas/RedirectUri"},"expires_in":{"type":"integer","const":600}}},"LoginResultRequest":{"type":"object","additionalProperties":false,"required":["client_id","client_secret","session_key","redirect_uri"],"properties":{"client_id":{"type":"string","minLength":1,"maxLength":100},"client_secret":{"type":"string","minLength":1,"maxLength":200},"session_key":{"type":"string","pattern":"^[A-Za-z0-9_-]{43}$"},"redirect_uri":{"$ref":"#/components/schemas/RedirectUri"}}},"LoginResult":{"type":"object","required":["status"],"properties":{"status":{"type":"string","enum":["pending","succeeded","failed"]},"profile":{"$ref":"#/components/schemas/Profile"},"error":{"type":"string","enum":["access_denied","invalid_provider_response","provider_unavailable"]}}},"Provider":{"type":"string","enum":["google","github","email"]},"RedirectUri":{"type":"string","format":"uri","maxLength":2048,"x-validation":"redirect","description":"Exact registered HTTPS URL or HTTP loopback; no credentials, query or fragment."},"TokenRequest":{"type":"object","additionalProperties":false,"required":["grant_type","client_id","client_secret","code","redirect_uri","code_verifier"],"properties":{"grant_type":{"type":"string","const":"authorization_code"},"client_id":{"type":"string","maxLength":100},"client_secret":{"type":"string","minLength":1,"maxLength":200},"code":{"type":"string","minLength":1,"maxLength":200},"redirect_uri":{"$ref":"#/components/schemas/RedirectUri"},"code_verifier":{"type":"string","pattern":"^[A-Za-z0-9._~-]{43,128}$"}}},"TokenResponse":{"type":"object","required":["access_token","token_type","expires_in","scope"],"properties":{"access_token":{"type":"string","pattern":"^aop_[A-Za-z0-9_-]{43}$"},"token_type":{"type":"string","const":"Bearer"},"expires_in":{"type":"integer","const":900},"scope":{"type":"string","const":"profile"}}},"Profile":{"type":"object","required":["subject","provider","providerSubject","name","username","email","emailVerified","avatarUrl"],"properties":{"subject":{"type":"string"},"provider":{"$ref":"#/components/schemas/Provider"},"providerSubject":{"type":"string"},"name":{"type":["string","null"]},"username":{"type":["string","null"]},"email":{"type":["string","null"]},"emailVerified":{"type":"boolean"},"avatarUrl":{"type":["string","null"]}}},"ProviderStatus":{"type":"object","required":["id","configured","enabled","available"],"properties":{"id":{"$ref":"#/components/schemas/Provider"},"configured":{"type":"boolean"},"enabled":{"type":"boolean"},"available":{"type":"boolean"}}},"ProviderStatuses":{"type":"array","items":{"$ref":"#/components/schemas/ProviderStatus"}},"ApiError":{"type":"object","required":["error"],"properties":{"error":{"type":"string"},"message":{"type":"string"}}},"Transaction":{"type":"object","required":["state","codeVerifier","codeChallenge","createdAt","expiresAt"],"properties":{"state":{"type":"string","pattern":"^[A-Za-z0-9_-]{43}$"},"codeVerifier":{"type":"string","pattern":"^[A-Za-z0-9._~-]{43,128}$"},"codeChallenge":{"type":"string","pattern":"^[A-Za-z0-9_-]{43}$"},"createdAt":{"type":"integer"},"expiresAt":{"type":"integer"}}},"BrowserStartLoginParameters":{"type":"object","additionalProperties":false,"required":["provider"],"properties":{"provider":{"$ref":"#/components/schemas/Provider"},"authUrl":{"type":"string","minLength":1,"maxLength":2048}}},"BrowserAuthParameters":{"type":"object","additionalProperties":false,"required":[],"properties":{"authUrl":{"type":"string","minLength":1,"maxLength":2048}}},"AppOrigin":{"type":"string","format":"uri","pattern":"^https?://[^/?#]+$","maxLength":2048,"x-validation":"redirect","description":"Exact application origin without a path or trailing slash. HTTPS or HTTP loopback only."},"ManagedAuthConfiguration":{"type":"object","additionalProperties":false,"required":["clientId","clientSecret","origin"],"properties":{"clientId":{"type":"string","minLength":1,"maxLength":100},"clientSecret":{"type":"string","minLength":1,"maxLength":200},"origin":{"$ref":"#/x-sdk-schemas/AppOrigin"},"authPath":{"type":"string","pattern":"^/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+$"},"returnTo":{"type":"string","minLength":1,"maxLength":2048},"sessionMaxAge":{"type":"integer"},"sessionSecret":{"type":"string","minLength":32,"maxLength":2000},"baseUrl":{"type":"string"}}},"ManagedLoginCookie":{"type":"object","additionalProperties":false,"required":["provider","loginAttempt"],"properties":{"provider":{"$ref":"#/components/schemas/Provider"},"loginAttempt":{"$ref":"#/x-sdk-schemas/LoginAttempt"}}},"ManagedSessionCookie":{"type":"object","additionalProperties":false,"required":["profile","expiresAt"],"properties":{"profile":{"$ref":"#/components/schemas/Profile"},"expiresAt":{"type":"integer"}}},"SDKConfiguration":{"type":"object","additionalProperties":false,"required":["clientId"],"properties":{"clientId":{"type":"string","minLength":1},"clientSecret":{"type":"string","minLength":1},"baseUrl":{"type":"string"},"timeoutMs":{"type":"integer"}}},"EmptyParameters":{"type":"object","additionalProperties":false,"required":[],"properties":{}},"StartLoginParameters":{"type":"object","additionalProperties":false,"required":["provider","redirectUri"],"properties":{"provider":{"$ref":"#/components/schemas/Provider"},"redirectUri":{"$ref":"#/components/schemas/RedirectUri"}}},"LoginAttempt":{"type":"object","additionalProperties":false,"required":["sessionKey","redirectUri","expiresAt"],"properties":{"sessionKey":{"type":"string","pattern":"^[A-Za-z0-9_-]{43}$"},"redirectUri":{"$ref":"#/components/schemas/RedirectUri"},"expiresAt":{"type":"integer"}},"description":"Private backend login attempt. Store in the initiating browser\'s server session, never in a URL or frontend storage. expiresAt is Unix seconds."},"StartedLogin":{"type":"object","additionalProperties":false,"required":["url","loginAttempt"],"properties":{"url":{"$ref":"#/components/schemas/RedirectUri"},"loginAttempt":{"$ref":"#/x-sdk-schemas/LoginAttempt"}}},"CompleteLoginParameters":{"type":"object","additionalProperties":false,"required":["loginAttempt"],"properties":{"loginAttempt":{"$ref":"#/x-sdk-schemas/LoginAttempt"}}},"PendingLogin":{"type":"object","required":["status"],"properties":{"status":{"type":"string","const":"pending"}}},"CompletedLogin":{"type":"object","required":["status","profile"],"properties":{"status":{"type":"string","const":"succeeded"},"profile":{"$ref":"#/components/schemas/Profile"}}},"FailedLogin":{"type":"object","required":["status","error"],"properties":{"status":{"type":"string","const":"failed"},"error":{"type":"string","enum":["access_denied","invalid_provider_response","provider_unavailable"]}}},"ProfileTokenParameters":{"type":"object","additionalProperties":false,"required":["accessToken"],"properties":{"accessToken":{"type":"string","minLength":1}}},"LoginURLParameters":{"type":"object","additionalProperties":false,"required":["provider","redirectUri","state","codeChallenge"],"properties":{"provider":{"$ref":"#/components/schemas/Provider"},"redirectUri":{"$ref":"#/components/schemas/RedirectUri"},"state":{"type":"string","minLength":16,"maxLength":512},"codeChallenge":{"type":"string","pattern":"^[A-Za-z0-9_-]{43}$"}}},"LoginCallbackParameters":{"type":"object","additionalProperties":false,"required":["callbackUrl","redirectUri","state","expiresAt"],"properties":{"callbackUrl":{"type":"string"},"redirectUri":{"$ref":"#/components/schemas/RedirectUri"},"state":{"type":"string","minLength":1},"expiresAt":{"type":"integer"}}},"LoginCallbackCode":{"type":"object","additionalProperties":false,"required":["state","code"],"properties":{"state":{"type":"string"},"code":{"type":"string","minLength":1}}},"LoginCallbackError":{"type":"object","additionalProperties":false,"required":["state","error"],"properties":{"state":{"type":"string"},"error":{"type":"string","minLength":1}}}},"operations":{"createLoginSession":{"id":"createLoginSession","path":"/v1/login/session","method":"POST","auth":"client","requestSchema":"LoginSessionRequest","responseSchema":"LoginSessionResponse","successStatus":200,"inputs":{"client_id":{"param":"clientId"},"client_secret":{"param":"clientSecret"},"session_key":{"param":"sessionKey"},"provider":{"param":"provider"},"redirect_uri":{"param":"redirectUri"}}},"loginResult":{"id":"loginResult","path":"/v1/login/result","method":"POST","auth":"client","requestSchema":"LoginResultRequest","responseSchema":"LoginResult","successStatus":200,"inputs":{"client_id":{"param":"clientId"},"client_secret":{"param":"clientSecret"},"session_key":{"param":"sessionKey"},"redirect_uri":{"param":"redirectUri"}}},"exchangeCode":{"id":"exchangeCode","path":"/v1/token","method":"POST","auth":"client","requestSchema":"TokenRequest","responseSchema":"TokenResponse","successStatus":200,"inputs":{"grant_type":{"constant":"authorization_code"},"client_id":{"param":"clientId"},"client_secret":{"param":"clientSecret"},"code":{"param":"code"},"redirect_uri":{"param":"redirectUri"},"code_verifier":{"param":"codeVerifier"}}},"profile":{"id":"profile","path":"/v1/profile","method":"GET","auth":"bearer","requestSchema":null,"responseSchema":"Profile","successStatus":200,"inputs":{}},"revoke":{"id":"revoke","path":"/v1/revoke","method":"POST","auth":"bearer","requestSchema":null,"responseSchema":null,"successStatus":204,"inputs":{}},"providers":{"id":"providers","path":"/api/providers","method":"GET","auth":"none","requestSchema":null,"responseSchema":"ProviderStatuses","successStatus":200,"inputs":{}}},"authorization":{"path":"/authorize","parameters":[{"name":"client_id","in":"query","required":true,"schema":{"type":"string","minLength":1}},{"name":"provider","in":"query","required":true,"schema":{"$ref":"#/components/schemas/Provider"}},{"name":"redirect_uri","in":"query","required":true,"schema":{"$ref":"#/components/schemas/RedirectUri"}},{"name":"state","in":"query","required":true,"schema":{"type":"string","minLength":16,"maxLength":512}},{"name":"code_challenge","in":"query","required":true,"schema":{"type":"string","pattern":"^[A-Za-z0-9_-]{43}$"}},{"name":"code_challenge_method","in":"query","required":true,"schema":{"type":"string","const":"S256"}},{"name":"response_type","in":"query","required":true,"schema":{"type":"string","const":"code"}}]},"transaction":{"lifetimeSeconds":600,"entropyBytes":32,"description":"Create random state and a PKCE verifier/challenge. Persist this transaction in the initiating browser or app session.","input":{"type":"object","properties":{},"additionalProperties":false}},"defaultOrigin":"https://api.anyoauth.com"}')
  SCHEMAS = DESCRIPTORS.fetch('schemas')
  class Error < StandardError
    attr_reader :status, :code
    def initialize(status = 0, code = 'invalid_argument', message = 'Invalid input')
      @status, @code = status, code
      super(message)
    end
  end
  class Client
    def initialize(client_id = '', client_secret = '', base_url = DESCRIPTORS['defaultOrigin'])
      @client_id, @client_secret, @base_url = client_id, client_secret, url(base_url, true)
    end
    def url(value, origin = false)
      raise Error.new unless value.is_a?(String) && !value.match?(/[\s\\]/)
      u = URI.parse(value)
      raise Error.new unless u.host && !u.userinfo && !value.include?('?') && !value.include?('#') && !value.split('://',2).last.split(/[\/?#]/).first.include?('@')
      raise Error.new unless u.scheme == 'https' || (u.scheme == 'http' && ['localhost','127.0.0.1','[::1]'].include?(u.host))
      raise Error.new if origin && !['','/'].include?(u.path)
      origin ? value.sub(%r{/+$}, '') : value
    rescue URI::InvalidURIError, URI::InvalidComponentError
      raise Error.new
    end
    def validate(value, schema)
      return validate(value, SCHEMAS.fetch(schema['$ref'].split('/').last)) if schema['$ref']
      types = Array(schema['type'])
      matches = {'null'=>value.nil?, 'string'=>value.is_a?(String), 'integer'=>value.is_a?(Integer) || (value.is_a?(Float) && value.finite? && value == value.to_i), 'boolean'=>[true,false].include?(value), 'object'=>value.is_a?(Hash), 'array'=>value.is_a?(Array)}
      raise Error.new if !types.empty? && !types.any? { |t| matches[t] }
      raise Error.new if schema.key?('const') && value != schema['const']
      raise Error.new if schema['enum'] && !schema['enum'].include?(value)
      if value.is_a?(String)
        raise Error.new if value.length < schema.fetch('minLength',0) || value.length > schema.fetch('maxLength',Float::INFINITY)
        raise Error.new if schema['pattern'] && !Regexp.new(schema['pattern'].sub(/\$$/, '\\z')).match?(value)
        url(value) if schema['x-validation'] == 'redirect'
      end
      if value.is_a?(Hash)
        raise Error.new unless Array(schema['required']).all? { |k| value.key?(k) }
        props = schema.fetch('properties', {})
        raise Error.new if schema['additionalProperties'] == false && (value.keys-props.keys).any?
        props.each { |k,s| validate(value[k], s) if value.key?(k) }
      end
      value.each { |item| validate(item, schema['items']) } if value.is_a?(Array) && schema['items']
      value
    end
    def request(action, params)
      op = DESCRIPTORS['operations'].fetch(action)
      headers = {'Accept'=>'application/json', 'User-Agent'=>'AnyOAuth-ruby/0.2.0'}
      if op['auth'] == 'bearer'
        token = params['accessToken']
        raise Error.new unless token.is_a?(String) && token.match?(%r{\A[A-Za-z0-9._~+/-]+=*\z})
        headers['Authorization'] = 'Bearer '+token
      end
      body = nil
      if op['requestSchema']
        values = params.merge('clientId'=>@client_id, 'clientSecret'=>@client_secret)
        data = op['inputs'].to_h { |k,v| [k, v.key?('constant') ? v['constant'] : values[v['param']]] }
        validate(data, SCHEMAS[op['requestSchema']])
        body = JSON.generate(data)
        headers['Content-Type'] = 'application/json'
      end
      begin
        uri = URI.parse(@base_url + op['path'])
        http = Net::HTTP.new(uri.host, uri.port, nil)
        http.use_ssl = uri.scheme == 'https'
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
        http.open_timeout = http.read_timeout = http.write_timeout = 10
        http.max_retries = 0
        req = Net::HTTPGenericRequest.new(op['method'], !body.nil?, true, uri.request_uri, headers)
        req.body = body unless body.nil?
        response = http.request(req)
      rescue StandardError
        raise Error.new(0, 'transport_error', 'HTTP request failed')
      end
      status = response.code.to_i
      if status != op['successStatus']
        raise Error.new(status, 'protocol_error', 'Unexpected response status') if status >= 200 && status < 300
        code, message = 'protocol_error', 'Invalid error response'
        begin
          error = validate(JSON.parse(response.body), SCHEMAS['ApiError'])
          code, message = error['error'], error.fetch('message', 'HTTP request failed')
        rescue StandardError
          # Infrastructure errors may be non-JSON; never expose raw response bytes.
        end
        raise Error.new(status, code, message)
      end
      return nil unless op['responseSchema']
      begin
        validate(JSON.parse(response.body), SCHEMAS[op['responseSchema']])
      rescue StandardError
        raise Error.new(status, 'protocol_error', 'Invalid API response')
      end
    end
    def create_login_session(params = {})
      request('createLoginSession', params)
    end
    def login_result(params = {})
      request('loginResult', params)
    end
    def exchange_code(params = {})
      request('exchangeCode', params)
    end
    def profile(params = {})
      request('profile', params)
    end
    def revoke(params = {})
      request('revoke', params)
    end
    def providers(params = {})
      request('providers', params)
    end
    def start_login(params)
      validate(params, SCHEMAS['StartLoginParameters'])
      transaction = create_transaction
      attempt = {'sessionKey'=>transaction['state'], 'redirectUri'=>params['redirectUri'], 'expiresAt'=>transaction['expiresAt']}
      response = create_login_session(params.merge('sessionKey'=>attempt['sessionKey']))
      validate({'url'=>response['authorization_url'], 'loginAttempt'=>attempt}, SCHEMAS['StartedLogin'])
    end
    def complete_login(params)
      validate(params, SCHEMAS['CompleteLoginParameters'])
      attempt = params['loginAttempt']
      raise Error.new(0, 'invalid_argument', 'Login attempt expired. Start login again.') if attempt['expiresAt'] <= Time.now.to_i
      result = login_result({'sessionKey'=>attempt['sessionKey'], 'redirectUri'=>attempt['redirectUri']})
      begin
        validate(result, SCHEMAS[{'pending'=>'PendingLogin','succeeded'=>'CompletedLogin','failed'=>'FailedLogin'}[result['status']]])
      rescue Error
        raise Error.new(200, 'protocol_error', 'Invalid login result')
      end
    end
    def get_profile(params = {})
      profile(params)
    end
    def get_providers(params = {})
      providers(params)
    end
    def revoke_profile_token(params = {})
      revoke(params)
    end
    def create_login_attempt(params = {})
      create_transaction(params)
    end
    def create_login_url(params = {})
      authorization_url(params)
    end
    def validate_login_callback(params = {})
      validate_callback(params)
    end
    def pkce_challenge(params)
      v = params['codeVerifier']
      raise Error.new unless v.is_a?(String) && v.match?(/\A[A-Za-z0-9._~-]{43,128}\z/)
      Base64.urlsafe_encode64(Digest::SHA256.digest(v), padding: false)
    end
    def create_transaction(_params = {})
      settings = DESCRIPTORS['transaction']
      state, verifier = 2.times.map { SecureRandom.urlsafe_base64(settings['entropyBytes'], false) }
      now = Time.now.to_i
      validate({'state'=>state,'codeVerifier'=>verifier,'codeChallenge'=>pkce_challenge('codeVerifier'=>verifier),'createdAt'=>now,'expiresAt'=>now+settings['lifetimeSeconds']}, SCHEMAS['Transaction'])
    end
    def authorization_url(params)
      values = params.merge('clientId'=>@client_id)
      query = DESCRIPTORS['authorization']['parameters'].to_h do |p|
        s = p['schema']; key = p['name'].gsub(/_([a-z])/) { $1.upcase }
        [p['name'], validate(s.key?('const') ? s['const'] : values[key], s)]
      end
      @base_url + DESCRIPTORS['authorization']['path'] + '?' + URI.encode_www_form(query)
    end
    def validate_callback(params)
      redirect = url(params['redirectUri'])
      callback, state, expiry = params.values_at('callbackUrl','state','expiresAt')
      raise Error.new unless state.is_a?(String) && !state.empty? && expiry.is_a?(Integer) && expiry > Time.now.to_i
      raise Error.new unless callback.is_a?(String) && !callback.match?(/[\s\\#]/) && callback.split('?',2)[0] == redirect
      query = callback.split('?',2)[1] || ''
      raise Error.new if query.match?(/%(?![0-9a-fA-F]{2})/)
      pairs = URI.decode_www_form(query).group_by(&:first).transform_values { |p| p.map(&:last) }
      raise Error.new if ['state','code','error'].any? { |k| pairs.fetch(k,[]).length > 1 }
      actual = pairs.fetch('state',[''])[0]
      # Compare fixed-size digests without an early exit, including on older OpenSSL gems.
      left, right = [actual,state].map { |s| Digest::SHA256.digest(s).bytes }
      difference = left.zip(right).reduce(0) { |bits,(a,b)| bits | (a ^ b) }
      raise Error.new unless difference == 0
      raise Error.new if pairs.key?('code') == pairs.key?('error')
      key = pairs.key?('code') ? 'code' : 'error'
      raise Error.new if pairs[key][0].empty?
      {key=>pairs[key][0], 'state'=>actual}
    rescue ArgumentError
      raise Error.new
    end
    private :url, :request
  end
end
