Gem::Specification.new do |s|
  s.name = 'anyoauth-sdk'
  s.version = '0.2.0'
  s.summary = 'AnyOAuth confidential backend SDK'
  s.authors = ['AnyOAuth contributors']
  s.license = 'MIT'
  s.required_ruby_version = '>= 2.6'
  s.files = Dir['lib/**/*.rb'] + ['LICENSE', 'README.md', 'schema.json']
  s.require_paths = ['lib']
end
