import json
from core.risk import analyze
from core.protector import protect, open_envelope, IntegrityError
from crypto.modern import generate_rsa_keypair

priv, pub = generate_rsa_keypair()

low = "Let's meet tomorrow at 5pm"
med = "my email is sara@gmail.com, call 01012345678"
high = "card 4111 1111 1111 1111 and password: Sup3rS3cret!"
for msg in (low, med, high):
    a = analyze(msg); print(a["score"], a["level"], a["reasons"], [(msg[s:e], k) for s, e, k in a["highlights"]])
assert analyze(low)["level"] == "Low" and analyze(med)["level"] == "Medium" and analyze(high)["level"] == "High"

for msg, pw, key in ((low, "pw", None), (med, None, pub), (high, "pw", pub)):
    env = protect(msg, pw, key)
    res = open_envelope(json.dumps(env), pw, priv)
    assert res["text"] == msg, res
    print(env["risk"], env["scheme"])

# validation
for args in ((high, None, pub), (high, "pw", None), (med, None, None)):
    try: protect(*args); assert False
    except ValueError as e: print("OK:", e)

# tampering
env = protect(low, "pw")
env["payload"]["ciphertext"] = env["payload"]["ciphertext"][:-4] + "AAAA"
try: open_envelope(env, "pw"); assert False
except IntegrityError as e: print("OK:", e)
# wrong password
env = protect(low, "pw")
try: open_envelope(env, "bad"); assert False
except ValueError as e: print("OK:", e)
try: open_envelope("not json"); assert False
except ValueError as e: print("OK:", e)
print("PROTECTOR OK")
