require_relative 'spec_helper'

begin
  require 'webauthn/fake_client'
rescue LoadError
else
describe 'Rodauth webauthn_login feature' do
  it "should handle logging in via webauthn authentication without password" do
    rodauth do
      enable :logout, :webauthn_login
      hmac_secret '123'
    end
    first_request = nil
    roda do |r|
      first_request ||= r
      r.rodauth

      if rodauth.logged_in?
        view :content=>"Logged In via #{rodauth.authenticated_by.join(' and ')}"
      else    
        view :content=>"Not Logged In"
      end
    end

    visit '/'
    page.html.must_include 'Not Logged In'

    origin = first_request.base_url
    webauthn_client = WebAuthn::FakeClient.new(origin)

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'
    page.html.must_include 'Logged In via password'

    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'Password', :with=>'0123456789'
    fill_in 'webauthn_setup', :with=>webauthn_client.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'
    page.find('#notice_flash').text.must_equal 'WebAuthn authentication is now setup'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via password and webauthn'

    logout

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'
    page.html.must_include 'Logged In via password'

    logout

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge+'1').to_json
    click_button 'Authenticate Using WebAuthn'
    page.find('#error_flash').text.must_equal "There was an error authenticating via WebAuthn"
    page.current_path.must_equal '/login'

    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge).to_json
    click_button 'Authenticate Using WebAuthn'
    page.find('#notice_flash').text.must_equal 'You have been logged in'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via webauthn'
  end

  [true, false].each do |before|
    it "should handle confirming password as second factor authentication after logging in via webauthn, when loading webauth_login #{before ? "before" : "after"}" do
      rodauth do
        features = [:confirm_password, :webauthn_login]
        features.reverse! if before
        enable :logout, :jwt, *features
        hmac_secret '123'
      end
      first_request = nil
      roda do |r|
        first_request ||= r
        r.rodauth

        if rodauth.logged_in?
          view :content=>"Logged In via #{rodauth.authenticated_by.join(' and ')}"
        else    
          view :content=>"Not Logged In"
        end
      end

      visit '/'
      page.html.must_include 'Not Logged In'

      origin = first_request.base_url
      webauthn_client = WebAuthn::FakeClient.new(origin)

      visit '/login'
      fill_in 'Login', :with=>'foo@example.com'
      click_button 'Login'
      fill_in 'Password', :with=>'0123456789'
      click_button 'Login'
      page.html.must_include 'Logged In via password'

      visit '/webauthn-setup'
      challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
      fill_in 'Password', :with=>'0123456789'
      fill_in 'webauthn_setup', :with=>webauthn_client.create(challenge: challenge).to_json
      click_button 'Setup WebAuthn Authentication'
      page.find('#notice_flash').text.must_equal 'WebAuthn authentication is now setup'
      page.current_path.must_equal '/'
      page.html.must_include 'Logged In via password and webauthn'

      logout

      fill_in 'Login', :with=>'foo@example.com'
      click_button 'Login'
      challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
      fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge).to_json
      click_button 'Authenticate Using WebAuthn'
      page.find('#notice_flash').text.must_equal 'You have been logged in'
      page.current_path.must_equal '/'
      page.html.must_include 'Logged In via webauthn'

      visit '/multifactor-auth'
      fill_in 'Password', :with=>'0123456789'
      click_button 'Confirm Password'
      page.html.must_include 'Logged In via password and webauthn'

      logout
      visit '/login'
      fill_in 'Login', :with=>'foo@example.com'
      click_button 'Login'
      fill_in 'Password', :with=>'0123456789'
      click_button 'Login'
      visit '/multifactor-auth'
      challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
      fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge).to_json
      click_button 'Authenticate Using WebAuthn'
      page.find('#notice_flash').text.must_equal 'You have been multifactor authenticated'
      page.current_path.must_equal '/'
      page.html.must_include 'Logged In via password and webauthn'
    end
  end

  it "should handle regular two factor webauthn authentication after password authentication" do
    rodauth do
      enable :logout, :webauthn_login, :confirm_password
      hmac_secret '123'
    end
    first_request = nil
    roda do |r|
      first_request ||= r
      r.rodauth

      if rodauth.logged_in?
        view :content=>"Logged In via #{rodauth.authenticated_by.join(' and ')}"
      else    
        view :content=>"Not Logged In"
      end
    end

    visit '/'
    page.html.must_include 'Not Logged In'

    origin = first_request.base_url
    webauthn_client = WebAuthn::FakeClient.new(origin)

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'
    page.html.must_include 'Logged In via password'

    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'Password', :with=>'0123456789'
    fill_in 'webauthn_setup', :with=>webauthn_client.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'
    page.find('#notice_flash').text.must_equal 'WebAuthn authentication is now setup'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via password and webauthn'

    logout

    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'
    page.html.must_include 'Logged In via password'

    visit '/webauthn-auth'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge).to_json
    click_button 'Authenticate Using WebAuthn'
    page.find('#notice_flash').text.must_equal 'You have been multifactor authenticated'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via password and webauthn'
  end

  it "should allow treating user verification as 2nd factor" do
    rodauth do
      enable :webauthn_login, :logout
      hmac_secret '123'
      webauthn_login_user_verification_additional_factor? true
      account_password_hash_column :ph
    end
    first_request = nil
    roda do |r|
      first_request ||= r
      r.rodauth
      rodauth.require_authentication
      r.root{view :content=>"Authenticated by: #{rodauth.authenticated_by}"}
    end

    visit '/'

    origin = first_request.base_url
    webauthn_client = WebAuthn::FakeClient.new(origin)

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'

    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'Password', :with=>'0123456789'
    fill_in 'webauthn_setup', :with=>webauthn_client.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'

    logout

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge).to_json
    click_button 'Authenticate Using WebAuthn'
    find("#error_flash").text.must_equal "You need to authenticate via an additional factor before continuing"

    logout

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge, user_verified: true).to_json
    click_button 'Authenticate Using WebAuthn'
    find("#notice_flash").text.must_equal "You have been logged in"
    page.text.must_include 'Authenticated by: ["webauthn", "webauthn-verification"]'

    logout
    DB[:accounts].update(:ph=>nil)

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge).to_json
    click_button 'Authenticate Using WebAuthn'
    find("#notice_flash").text.must_equal "You have been logged in"
    page.text.must_include 'Authenticated by: ["webauthn"]'
  end

  [:explicit, :implicit].each do |user_verification_type|
    it "should require user verification if webauthn_user_verification is required #{user_verification_type}ly" do
      rodauth do
        enable :webauthn_login, :logout
        hmac_secret '123'
        if user_verification_type == :implicit
          webauthn_user_verification 'required'
        else
          webauthn_user_verification_required? true
        end
      end
      first_request = nil
      roda do |r|
        first_request ||= r
        r.rodauth
        r.root{view :content=>rodauth.logged_in? ? "Logged In via #{rodauth.authenticated_by.join(' and ')}" : "Not Logged In"}
      end

      visit '/login'
      fill_in 'Login', :with=>'foo@example.com'
      click_button 'Login'
      fill_in 'Password', :with=>'0123456789'
      click_button 'Login'

      origin = first_request.base_url
      webauthn_client = nil
      setup = lambda do |user_verified|
        webauthn_client = WebAuthn::FakeClient.new(origin)
        visit '/webauthn-setup'
        challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
        fill_in 'Password', :with=>'0123456789'
        fill_in 'webauthn_setup', :with=>webauthn_client.create(challenge: challenge, user_verified: user_verified).to_json
        click_button 'Setup WebAuthn Authentication'
      end

      setup.call(false)
      page.find('#error_flash').text.must_equal 'Error setting up WebAuthn authentication'
      DB[:account_webauthn_keys].must_be :empty?

      setup.call(true)
      page.find('#notice_flash').text.must_equal 'WebAuthn authentication is now setup'

      logout

      login = lambda do |user_verified|
        visit '/login'
        fill_in 'Login', :with=>'foo@example.com'
        click_button 'Login'
        challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
        fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge, user_verified: user_verified).to_json
        click_button 'Authenticate Using WebAuthn'
      end

      login.call(false)
      page.find('#error_flash').text.must_equal 'There was an error authenticating via WebAuthn'
      visit '/'
      page.html.must_include 'Not Logged In'

      login.call(true)
      page.find('#notice_flash').text.must_equal 'You have been logged in'
      page.html.must_include 'Logged In via webauthn'
    end
  end

  it "should not allow login using already logged in account" do
    rodauth do
      enable :logout, :create_account, :webauthn_login
      hmac_secret '123'
      require_login_confirmation? false
      require_password_confirmation? false
      already_logged_in{}
    end
    first_request = nil
    roda do |r|
      first_request ||= r
      r.rodauth

      r.root{view :content=>""}
      r.get('page') do
        rodauth.require_login
        rodauth.account_from_session
        rodauth.account[:email]
      end
    end

    visit '/create-account'
    fill_in 'Login', :with=>'foo@example2.com'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Create Account'

    logout

    visit '/'

    origin = first_request.base_url
    webauthn_client = WebAuthn::FakeClient.new(origin)

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'

    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'Password', :with=>'0123456789'
    fill_in 'webauthn_setup', :with=>webauthn_client.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'

    logout

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge).to_json
    click_button 'Authenticate Using WebAuthn'

    visit '/page'
    page.body.must_equal "foo@example.com"

    # Test when victim account doesn't have webauthn enabled
    visit "/login"
    fill_in 'Login', :with=>'foo@example2.com'
    click_button 'Login'
    proc{page.find('#webauthn-auth-form')}.must_raise Capybara::ElementNotFound

    logout

    visit '/login'
    fill_in 'Login', :with=>'foo@example2.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'

    webauthn_client2 = WebAuthn::FakeClient.new(origin)
    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'Password', :with=>'0123456789'
    fill_in 'webauthn_setup', :with=>webauthn_client2.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'

    logout
    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge).to_json
    click_button 'Authenticate Using WebAuthn'

    # Test when victim account has webauthn enabled
    visit '/login'
    fill_in 'Login', :with=>'foo@example2.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge).to_json
    click_button 'Authenticate Using WebAuthn'
    page.find('#error_flash').text.must_equal "There was an error authenticating via WebAuthn"

    visit '/page'
    page.body.must_equal "foo@example.com"
  end

  it "should allow returning to requested location when login is required" do
    rodauth do
      enable :logout, :webauthn_login
      hmac_secret '123'
      login_return_to_requested_location? true
    end
    first_request = nil
    roda do |r|
      first_request ||= r
      r.rodauth

      r.root{view :content=>""}
      r.get('page') do
        rodauth.require_login
        view :content=>""
      end
    end

    visit '/'

    origin = first_request.base_url
    webauthn_client = WebAuthn::FakeClient.new(origin)

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'

    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'Password', :with=>'0123456789'
    fill_in 'webauthn_setup', :with=>webauthn_client.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'

    logout

    visit '/page'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_auth', :with=>webauthn_client.get(challenge: challenge).to_json
    click_button 'Authenticate Using WebAuthn'
    page.current_path.must_equal '/page'
  end

  it "should allow adding and removing WebAuthn authenticators after logging in" do
    rodauth do
      enable :logout, :webauthn_login
      hmac_secret '123'
    end
    first_request = nil
    roda do |r|
      first_request ||= r
      r.rodauth

      if rodauth.logged_in?
        view :content=>"Logged In via #{rodauth.authenticated_by.join(' and ')}."
      else    
        view :content=>"Not Logged In"
      end
    end

    visit '/'
    page.html.must_include 'Not Logged In'

    origin = first_request.base_url
    webauthn_client1 = WebAuthn::FakeClient.new(origin)
    webauthn_client2 = WebAuthn::FakeClient.new(origin)

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'
    page.html.must_include 'Logged In via password.'

    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'Password', :with=>'0123456789'
    fill_in 'webauthn_setup', :with=>webauthn_client1.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'
    page.find('#notice_flash').text.must_equal 'WebAuthn authentication is now setup'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via password and webauthn.'

    logout

    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    webauthn_hash1 = webauthn_client1.get(challenge: challenge)
    fill_in 'webauthn_auth', :with=>webauthn_hash1.to_json
    click_button 'Authenticate Using WebAuthn'
    page.find('#notice_flash').text.must_equal 'You have been logged in'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via webauthn.'

    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'Password', :with=>'0123456789'
    fill_in 'webauthn_setup', :with=>webauthn_client2.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'
    page.find('#notice_flash').text.must_equal 'WebAuthn authentication is now setup'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via webauthn.'

    logout

    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    webauthn_hash2 = webauthn_client2.get(challenge: challenge)
    fill_in 'webauthn_auth', :with=>webauthn_hash2.to_json
    click_button 'Authenticate Using WebAuthn'
    page.find('#notice_flash').text.must_equal 'You have been logged in'
    page.html.must_include 'Logged In via webauthn.'

    visit '/webauthn-remove'
    fill_in 'Password', :with=>'0123456789'
    choose "webauthn-remove-#{webauthn_hash1["rawId"]}"
    click_button 'Remove WebAuthn Authenticator'
    page.find('#notice_flash').text.must_equal "WebAuthn authenticator has been removed"
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via webauthn.'

    visit '/webauthn-remove'
    fill_in 'Password', :with=>'0123456789'
    choose "webauthn-remove-#{webauthn_hash2["rawId"]}"
    click_button 'Remove WebAuthn Authenticator'
    page.find('#notice_flash').text.must_equal "WebAuthn authenticator has been removed"
    page.current_path.must_equal '/'
    page.html.must_include 'Not Logged In'

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'
    page.html.must_include 'Logged In via password.'
  end

  it "should require non-password two factor authentication to add/remove webauthn authentication if two factor authentication is enabled" do
    rodauth do
      enable :logout, :webauthn_login, :otp
      modifications_require_password? false
    end
    first_request = nil
    roda do |r|
      first_request ||= r
      r.rodauth

      if rodauth.logged_in?
        view :content=>"Logged In via #{rodauth.authenticated_by.join(' and ')}."
      else    
        view :content=>"Not Logged In"
      end
    end

    visit '/'
    page.html.must_include 'Not Logged In'

    origin = first_request.base_url
    webauthn_client1 = WebAuthn::FakeClient.new(origin)

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'
    page.html.must_include 'Logged In via password.'

    visit '/otp-setup'
    page.title.must_equal 'Setup TOTP Authentication'
    page.html.must_include '<svg' 
    secret_length = (ROTP::Base32.respond_to?(:random_base32) ? ROTP::Base32.random_base32 : ROTP::Base32.random).length
    secret = page.html.match(/Secret: ([a-z2-7]{#{secret_length}})/)[1]
    totp = ROTP::TOTP.new(secret)
    fill_in 'Authentication Code', :with=>totp.now
    click_button 'Setup TOTP Authentication'
    page.find('#notice_flash').text.must_equal 'TOTP authentication is now setup'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via password and totp.'

    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_setup', :with=>webauthn_client1.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'
    page.find('#notice_flash').text.must_equal 'WebAuthn authentication is now setup'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via password and totp.'

    logout

    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    webauthn_hash1 = webauthn_client1.get(challenge: challenge)
    fill_in 'webauthn_auth', :with=>webauthn_hash1.to_json
    click_button 'Authenticate Using WebAuthn'
    page.find('#notice_flash').text.must_equal 'You have been logged in'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via webauthn.'

    visit '/webauthn-setup'
    page.current_path.must_equal "/otp-auth"

    visit '/webauthn-remove'
    page.current_path.must_equal "/otp-auth"
  end

  it "should allow adding and removing WebAuthn authenticators after logging in if there is no password for account" do
    force_duplicate_authentication = false
    rodauth do
      enable :logout, :webauthn_login
      hmac_secret '123'
      after_webauthn_setup do
        two_factor_update_session('webauthn') if force_duplicate_authentication
      end
    end
    first_request = nil
    roda do |r|
      first_request ||= r
      r.rodauth

      if rodauth.logged_in?
        view :content=>"Logged In via #{rodauth.authenticated_by.join(' and ')}."
      else    
        view :content=>"Not Logged In"
      end
    end

    visit '/'
    page.html.must_include 'Not Logged In'

    origin = first_request.base_url
    webauthn_client1 = WebAuthn::FakeClient.new(origin)
    webauthn_client2 = WebAuthn::FakeClient.new(origin)

    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'
    page.html.must_include 'Logged In via password.'

    DB[PASSWORD_HASH_TABLE].delete

    force_duplicate_authentication = true
    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_setup', :with=>WebAuthn::FakeClient.new(origin).create(challenge: challenge).to_json
    proc{click_button 'Setup WebAuthn Authentication'}.must_raise Rodauth::Error
    force_duplicate_authentication = false

    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_setup', :with=>webauthn_client1.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'
    page.find('#notice_flash').text.must_equal 'WebAuthn authentication is now setup'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via password and webauthn.'

    logout

    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    webauthn_hash1 = webauthn_client1.get(challenge: challenge)
    fill_in 'webauthn_auth', :with=>webauthn_hash1.to_json
    click_button 'Authenticate Using WebAuthn'
    page.find('#notice_flash').text.must_equal 'You have been logged in'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via webauthn.'

    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'webauthn_setup', :with=>webauthn_client2.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'
    page.find('#notice_flash').text.must_equal 'WebAuthn authentication is now setup'
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via webauthn.'

    logout

    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    challenge = JSON.parse(page.find('#webauthn-auth-form')['data-credential-options'])['challenge']
    webauthn_hash2 = webauthn_client2.get(challenge: challenge)
    fill_in 'webauthn_auth', :with=>webauthn_hash2.to_json
    click_button 'Authenticate Using WebAuthn'
    page.find('#notice_flash').text.must_equal 'You have been logged in'
    page.html.must_include 'Logged In via webauthn.'

    visit '/webauthn-remove'
    choose "webauthn-remove-#{webauthn_hash1["rawId"]}"
    click_button 'Remove WebAuthn Authenticator'
    page.find('#notice_flash').text.must_equal "WebAuthn authenticator has been removed"
    page.current_path.must_equal '/'
    page.html.must_include 'Logged In via webauthn.'

    visit '/webauthn-remove'
    choose "webauthn-remove-#{webauthn_hash2["rawId"]}"
    click_button 'Remove WebAuthn Authenticator'
    page.find('#notice_flash').text.must_equal "WebAuthn authenticator has been removed"
    page.current_path.must_equal '/'
    page.html.must_include 'Not Logged In'
  end

  [true, false].each do |before|
    it "should allow webauthn login via json, when loading webauthn_login #{before ? "before" : "after"}" do
      rodauth do
        features = [:json, :webauthn_login]
        features.reverse! if before
        enable :logout, *features
        hmac_secret '123'
        domain "example.com"
      end
      first_request = nil
      roda(:json_no_enable) do |r|
        first_request ||= r
        r.rodauth
        rodauth.authenticated_by || ['']
      end

      json_request.must_equal [200, ['']]
      json_login
      json_request.must_equal [200, ['password']]

      origin = first_request.base_url
      webauthn_client = WebAuthn::FakeClient.new(origin)

      res = json_request('/webauthn-setup', :password=>'0123456789')
      setup_json = res[1].delete("webauthn_setup")
      challenge = res[1].delete("webauthn_setup_challenge")
      challenge_hmac = res[1].delete("webauthn_setup_challenge_hmac")
      webauthn_hash = webauthn_client.create(challenge: setup_json['challenge'])
      res = json_request('/webauthn-setup', :password=>'0123456789', :webauthn_setup=>webauthn_hash, :webauthn_setup_challenge=>challenge, :webauthn_setup_challenge_hmac=>challenge_hmac)
      res.must_equal [200, {'success'=>'WebAuthn authentication is now setup'}]

      json_logout
      json_request.must_equal [200, ['']]

      res = json_request('/webauthn-login')
      res.must_equal [401, {"field-error"=>["login", "no matching login"], "error"=>"There was an error authenticating via WebAuthn"}]

      res = json_request('/webauthn-login', :login=>'foo@example.com')
      auth_json = res[1].delete("webauthn_auth")
      challenge = res[1].delete("webauthn_auth_challenge")
      challenge_hmac = res[1].delete("webauthn_auth_challenge_hmac")
      res.must_equal [422, {"field-error"=>["webauthn_auth", "invalid webauthn authentication param"], "error"=>"There was an error authenticating via WebAuthn"}]

      res = json_request('/webauthn-login', :login=>'foo@example.com', :webauthn_auth=>webauthn_client.get(challenge: auth_json['challenge']), :webauthn_auth_challenge=>challenge, :webauthn_auth_challenge_hmac=>challenge_hmac)
      res.must_equal [200, {'success'=>'You have been logged in'}]
      json_request.must_equal [200, ['webauthn']]
    end
  end

  it "should support webauthn login using internal requests" do
    rodauth do
      enable :webauthn_login, :internal_request
      hmac_secret '123'
      domain "example.com"
    end
    roda do |r|
    end

    webauthn_client = WebAuthn::FakeClient.new("https://example.com")
    invalid_webauthn_client = WebAuthn::FakeClient.new("https://example.com")

    setup_params = app.rodauth.webauthn_setup_params(account_login: 'foo@example.com')
    app.rodauth.webauthn_setup(
      account_login: 'foo@example.com',
      webauthn_setup: webauthn_client.create(challenge: setup_params[:webauthn_setup][:challenge]),
      webauthn_setup_challenge: setup_params[:webauthn_setup_challenge],
      webauthn_setup_challenge_hmac: setup_params[:webauthn_setup_challenge_hmac]
    ).must_be_nil

    proc { app.rodauth.webauthn_login_params }.must_raise Rodauth::InternalRequestError
    proc { app.rodauth.webauthn_login_params(login: 'bar@example.com') }.must_raise Rodauth::InternalRequestError
    auth_params = app.rodauth.webauthn_login_params(login: 'foo@example.com')
    proc do
      app.rodauth.webauthn_login(
        webauthn_auth: invalid_webauthn_client.create(challenge: auth_params[:webauthn_auth][:challenge]),
        webauthn_auth_challenge: auth_params[:webauthn_auth_challenge],
        webauthn_auth_challenge_hmac: auth_params[:webauthn_auth_challenge_hmac]
      )
    end.must_raise Rodauth::InternalRequestError
    app.rodauth.webauthn_login(
      login: 'foo@example.com',
      webauthn_auth: webauthn_client.get(challenge: auth_params[:webauthn_auth][:challenge]),
      webauthn_auth_challenge: auth_params[:webauthn_auth_challenge],
      webauthn_auth_challenge_hmac: auth_params[:webauthn_auth_challenge_hmac]
    ).must_equal DB[:accounts].get(:id)

    auth_params = app.rodauth.webauthn_login_params(account_login: 'foo@example.com')
    app.rodauth.webauthn_login(
      account_login: 'foo@example.com',
      webauthn_auth: webauthn_client.get(challenge: auth_params[:webauthn_auth][:challenge]),
      webauthn_auth_challenge: auth_params[:webauthn_auth_challenge],
      webauthn_auth_challenge_hmac: auth_params[:webauthn_auth_challenge_hmac]
    ).must_equal DB[:accounts].get(:id)
  end

  it "should not allow replaying a webauthn login request using the original session cookie" do
    rodauth do
      enable :logout, :webauthn_login
      hmac_secret '123'
      auth_class_eval do
        # Simulate the authenticator taking 5 seconds to respond
        def webauthn_credential_challenge_hmac(challenge)
          hmac = super
          session[webauthn_challenge_timestamp_session_key] -= 5
          hmac
        end
      end
    end
    first_request = nil
    roda do |r|
      first_request ||= r
      r.rodauth
      r.root{view :content=>(rodauth.logged_in? ? "Logged In via #{rodauth.authenticated_by.join(' and ')}" : "Not Logged In")}
    end

    visit '/'
    webauthn_client = WebAuthn::FakeClient.new(first_request.base_url)
    visit '/login'
    fill_in 'Login', :with=>'foo@example.com'
    click_button 'Login'
    fill_in 'Password', :with=>'0123456789'
    click_button 'Login'
    visit '/webauthn-setup'
    challenge = JSON.parse(page.find('#webauthn-setup-form')['data-credential-options'])['challenge']
    fill_in 'Password', :with=>'0123456789'
    fill_in 'webauthn_setup', :with=>webauthn_client.create(challenge: challenge).to_json
    click_button 'Setup WebAuthn Authentication'
    page.find('#notice_flash').text.must_equal 'WebAuthn authentication is now setup'
    DB[:account_webauthn_keys].update(:sign_count=>0)

    2.times do
      logout
      # Credential last used well before the challenge is created
      DB[:account_webauthn_keys].update(:last_use=>Sequel.date_sub(Sequel::CURRENT_TIMESTAMP, :seconds=>60))
      visit '/login'
      fill_in 'Login', :with=>'foo@example.com'
      click_button 'Login'
      form = page.find('#webauthn-auth-form')
      challenge = JSON.parse(form['data-credential-options'])['challenge']
      params = {}
      form.all('input', visible: false).select{|i| i['name']}.each{|i| params[i['name']] = i['value'].to_s}
      params['webauthn_auth'] = webauthn_client.get(challenge: challenge, sign_count: 0).to_json
      cookie = get_cookie('rack.session')
      action = form['action']

      page.driver.post(action, params)
      visit '/'
      page.html.must_include 'Logged In via webauthn'
      logout

      set_cookie('rack.session', cookie)
      page.driver.post(action, params)
      visit '/'
      page.html.must_include 'Not Logged In'
    end
  end
end
end
