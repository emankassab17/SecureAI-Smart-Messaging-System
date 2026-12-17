from ai.security_scanner import scan_security

t1 = ("Hi Ahmed, my email is ahmed.ali@gmail.com, call me on 01012345678. "
      "password: MyS3cret! card 4111 1111 1111 1111 ID 29901011234567")
r = scan_security(t1)
for f in r["sensitive_info"]["findings"]:
    print(f)
print(r["phishing"])
types = [f["type"] for f in r["sensitive_info"]["findings"]]
assert sorted(types) == sorted(["Email", "Phone Number", "Password", "Credit Card", "National ID"]), types

t2 = "URGENT! Your account is suspended. Click here http://secure-login.xyz to verify your account NOW!!!"
r2 = scan_security(t2); print(r2["phishing"])
assert r2["phishing"]["prediction"].startswith("Spam")

t3 = "Hey, are we still meeting for lunch tomorrow at 2?"
r3 = scan_security(t3); print(r3["phishing"], r3["sensitive_info"])
assert r3["phishing"]["prediction"] == "Legitimate" and not r3["sensitive_info"]["is_sensitive"]
print("SCANNER OK")
