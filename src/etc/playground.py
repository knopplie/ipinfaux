import ipinfaux

email = "e@ma.il"
password = "pass@word.bq"

ip = "8.8.8.8"
jwt = ipinfaux.GetJWTByLogin.login(email, password)

req = ipinfaux.GetFullData(ip , jwt)
print(req.as_json())