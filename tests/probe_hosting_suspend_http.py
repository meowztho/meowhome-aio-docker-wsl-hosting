"""HTTP client run inside the installed disposable UI container."""

import base64
from html.parser import HTMLParser
from http.cookiejar import CookieJar
import json
import os
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, HTTPCookieProcessor, Request, build_opener


class SuspendForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.active = False
        self.inputs = {}

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == 'form':
            self.active = attrs.get('action') == '/hosting/customer-suspend'
        if self.active and tag == 'input' and attrs.get('name') in {'customer_id', 'revision', 'csrf_token'}:
            self.inputs[attrs['name']] = attrs['value']

    def handle_endtag(self, tag):
        if tag == 'form':
            self.active = False


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def main(customer_id, action):
    origin = 'http://127.0.0.1:8000'
    status_path = '/hosting/customer-status?' + urlencode({'customer_id': customer_id})
    credentials = os.environ['MEOWHOME_UI_USER'] + ':' + os.environ['MEOWHOME_UI_PASS']
    authorization = 'Basic ' + base64.b64encode(credentials.encode()).decode('ascii')
    opener = build_opener(HTTPCookieProcessor(CookieJar()), NoRedirect())

    def request(path, data=None, *, authenticated=True):
        headers = {'Origin': origin}
        if authenticated:
            headers['Authorization'] = authorization
        try:
            response = opener.open(Request(origin + path, data=data, headers=headers), timeout=385)
        except HTTPError as exc:
            response = exc
        with response:
            return response.status, response.read().decode('utf-8'), response.headers.get('Location')

    deadline = time.monotonic() + 30
    while True:
        try:
            status, html, _ = request(status_path)
            if status == 200:
                break
        except URLError:
            if time.monotonic() >= deadline:
                raise
        if time.monotonic() >= deadline:
            break
        time.sleep(0.5)

    result = {
        'get_status': status,
        'retry_offered': 'Dienststopp wiederholen' in html,
        'stop_confirmed': 'hat den Dienststopp bestätigt.' in html,
    }
    if action == 'submit' and status == 200:
        parser = SuspendForm()
        parser.feed(html)
        assert parser.inputs.keys() == {'customer_id', 'revision', 'csrf_token'}
        assert parser.inputs['customer_id'] == customer_id
        form = urlencode(parser.inputs).encode()
        post_path = '/hosting/customer-suspend'
        result['anonymous_post_status'] = request(post_path, form, authenticated=False)[0]
        result['invalid_csrf_status'] = request(
            post_path, urlencode(dict(parser.inputs, csrf_token='invalid')).encode()
        )[0]
        post_status, _, redirect = request(post_path, form)
        result['post_status'] = post_status
        result['redirect_to_status'] = redirect == status_path
    print(json.dumps(result))


if __name__ == '__main__':
    main(*sys.argv[1:])
