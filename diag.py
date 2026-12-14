import socket, ssl

for port, mode in ((465, "ssl"), (587, "plain")):
    print("---", port)
    try:
        s = socket.create_connection(("smtp.gmail.com", port), timeout=15)
        if mode == "ssl":
            s = ssl.create_default_context().wrap_socket(s, server_hostname="smtp.gmail.com")
            print("TLS OK. Certificate issuer:", dict(x[0] for x in s.getpeercert()["issuer"]))
        print("Banner:", s.recv(200))
    except Exception as e:
        print("FAILED:", type(e).__name__, e)