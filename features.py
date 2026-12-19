"""Offline feature extraction: no DNS, HTTP, network access or page execution."""
import ipaddress
import re
from urllib.parse import urlsplit, parse_qsl
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction import DictVectorizer

MAX_URL=2048
SAFE_SCHEMES={"http","https"}
def parse_url(value):
    if not isinstance(value,str) or not 1 <= len(value) <= MAX_URL:
        raise ValueError("URL must contain 1–2048 characters.")
    if any(ord(c)<=32 or ord(c)==127 for c in value) or "\\" in value:
        raise ValueError("Whitespace, controls and backslashes are not supported.")
    try:
        p=urlsplit(value)
        if p.scheme.lower() not in SAFE_SCHEMES or not p.hostname:
            raise ValueError("Enter an absolute HTTP or HTTPS URL.")
        if p.port is not None and not 1<=p.port<=65535:
            raise ValueError("Invalid port.")
        host=p.hostname.lower().rstrip(".")
        host=host.encode("idna").decode("ascii")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label) for label in host.split(".")) or len(host)>253:
                raise ValueError("Invalid hostname.")
        return p,host
    except (UnicodeError, ValueError) as exc:
        raise ValueError("Invalid or unsupported HTTP(S) URL.") from exc

def hostname(value):
    return parse_url(value)[1]

def lexical(value):
    p,host=parse_url(value)
    try:
        ipaddress.ip_address(host); ip=1
    except ValueError: ip=0
    path=p.path
    q=parse_qsl(p.query,keep_blank_values=True,max_num_fields=200)
    return {"http":int(p.scheme=="http"),"ip_host":ip,"userinfo":int(p.username is not None),
            "nonstandard_port":int(p.port not in (None,80,443)),
            "encoded_hostname":int("xn--" in host),"host_length":len(host),
            "host_dots":host.count("."),"host_digits":sum(c.isdigit() for c in host),
            "host_hyphens":host.count("-"),"path_length":len(path),"path_depth":len([x for x in path.split("/") if x]),
            "query_keys":len(q),"encoded_path":path.count("%"),"url_length":len(value)}

def sanitized_text(value):
    """Drop credentials, query parameter values and fragments from text features."""
    p,host=parse_url(value)
    q=parse_qsl(p.query,keep_blank_values=True,max_num_fields=200)
    return p.scheme.lower()+"://"+host+p.path.lower()+("?"+"&".join(sorted(k.lower() for k,_ in q)) if q else "")

def observed_signals(value):
    f=lexical(value)
    signals=[]
    if f["http"]: signals.append("Uses unencrypted HTTP.")
    if f["ip_host"]: signals.append("Hostname is a numeric IP address.")
    if f["userinfo"]: signals.append("URL contains user information before the host.")
    if f["nonstandard_port"]: signals.append("Nonstandard network port.")
    if f["encoded_hostname"]: signals.append("Hostname uses Punycode; visually similar names may exist.")
    if f["encoded_path"]: signals.append("Path uses percent encoding.")
    if f["host_dots"]>=4: signals.append("Hostname has multiple nested labels.")
    if f["url_length"]>=160: signals.append("Long URL.")
    return signals

class SanitizedText(BaseEstimator,TransformerMixin):
    def fit(self,X,y=None): return self
    def transform(self,X): return [sanitized_text(x) for x in X]

class LexicalFeatures(BaseEstimator,TransformerMixin):
    def __init__(self,sparse=True): self.sparse=sparse
    def fit(self,X,y=None):
        self.vectorizer_=DictVectorizer(sparse=self.sparse).fit([lexical(x) for x in X])
        return self
    def transform(self,X):
        return self.vectorizer_.transform([lexical(x) for x in X])
