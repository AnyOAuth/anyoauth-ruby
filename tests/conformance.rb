require_relative '../lib/anyoauth'
methods = {"createLoginSession"=>"create_login_session","loginResult"=>"login_result","exchangeCode"=>"exchange_code","profile"=>"profile","revoke"=>"revoke","providers"=>"providers","pkceChallenge"=>"pkce_challenge","authorizationUrl"=>"authorization_url","validateCallback"=>"validate_callback","createTransaction"=>"create_transaction","startLogin"=>"start_login","completeLogin"=>"complete_login","getProfile"=>"get_profile","getProviders"=>"get_providers","revokeProfileToken"=>"revoke_profile_token","createLoginAttempt"=>"create_login_attempt","createLoginURL"=>"create_login_url","validateLoginCallback"=>"validate_login_callback"}
begin
  v = JSON.parse(STDIN.read)
  c = AnyOAuth::Client.new(v.fetch('clientId',''), v.fetch('clientSecret',''), v.fetch('baseUrl','https://api.anyoauth.com'))
  raise AnyOAuth::Error.new unless methods.key?(v['action'])
  out = {ok:true, result:c.public_send(methods[v['action']], v.fetch('params',{}))}
rescue AnyOAuth::Error => e
  out = {ok:false, error:{status:e.status, code:e.code, message:e.message}}
rescue StandardError
  out = {ok:false, error:{status:0, code:'invalid_argument', message:'Invalid input'}}
end
puts JSON.generate(out)
