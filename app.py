from flask import Flask, render_template, url_for, abort, session, redirect, request, flash
import requests
from urllib.parse import urlencode
from forms import RegistrationForm, LoginForm
import os
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

app.config['OAUTH_PROVIDERS'] ={
    'google': {
        'client_id': os.environ.get('GOOGLE_CLIENT_ID'),
        'client_secret': os.environ.get('GOOGLE_CLIENT_SECRET'),
        'authorize_url': 'https://accounts.google.com/o/oauth2/auth',
        'token_url': 'https://accounts.google.com/o/oauth2/token',
        'userinfo': {
            'url': 'https://www.googleapis.com/oauth2/v3/userinfo',
            'email': lambda json: json['email'],
            # 'profile': lambda json: json['profile'],
        },
        'scopes': ['https://www.googleapis.com/auth/userinfo.email', 'https://www.googleapis.com/auth/userinfo.profile'],
    },  
}

app.config['SECRET_KEY'] = '62a548d300ca85b6711ef414567c735c'

@app.route('/login', methods=['GET', 'POST'])   
def login():
    form = LoginForm()
    return render_template('login.html', title='Login', form=form)

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    return render_template('register.html', title='Register', form=form)

@app.route('/home')
@app.route('/')
def home():
    return render_template('home.html', title='Home')

@app.route('/about')
def about():
    return render_template('about.html', title='About')

@app.route('/authorize/<provider>')
def oauth_authorize(provider):
    provider_data = app.config['OAUTH_PROVIDERS'].get(provider)
    if provider_data is None:
        abort(404)

    session['oauth2_state'] = app.config['SECRET_KEY']

    query_string = urlencode({
        'client_id': provider_data['client_id'],
        'redirect_uri': url_for('oauth_callback', provider=provider, _external = True),
        'response_type': 'code',
        'scope': ' '.join(provider_data['scopes']),
        'state': session['oauth2_state']
    })

    return redirect(provider_data['authorize_url'] + '?' + query_string) 

@app.route('/callback/<provider>')
def oauth_callback(provider):
    provider_data = app.config['OAUTH_PROVIDERS'].get(provider)
    if provider_data is None:
        abort(404)

    if 'error' in request.args:
        for k, v in request.args.items():
            if k.startswith('error'):
                flash(f"{k}: {v}")
        return redirect(url_for('home'))
    
    if request.args['state'] != session.get('oauth2_state'):
        abort(401)  

    if 'code' not in request.args:
        abort(401)

    response = requests.post(provider_data.get('token_url'), data={
        'client_id': provider_data.get('client_id'),
        'client_secret': provider_data.get('client_secret'),
        'code': request.args['code'],
        'grant_type': 'authorization_code',
        'redirect_uri': url_for('oauth_callback', provider=provider, _external=True),
    }, headers={'Accept': 'application/json'})

    if response.status_code != 200:
        abort(401)
    oauth2_token = response.json().get('access_token')
    if not oauth2_token:
        abort(401)

    response = requests.get(provider_data['userinfo']['url'], headers={
        'Authorization': 'Bearer ' + oauth2_token,
        'Accept': 'application/json',
    })

    if response.status_code != 200:
        abort(401)
    session['email'] = provider_data['userinfo']['email'](response.json())

    return redirect(url_for('home'))


if __name__ == '__main__':
    app.run(debug=True)