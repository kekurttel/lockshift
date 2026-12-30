import ssl,socket,sys
print(sys.version.split()[0], ssl.OPENSSL_VERSION)
def go(f=None):
  c=ssl.create_default_context(cafile="/lab/p384-ca.pem")
  if f: f(c)
  with c.wrap_socket(socket.create_connection(("localhost",18001)),server_hostname="localhost") as s: print(s.version(), s.group(), s.server_sigalg())
go(); 
def f(c): c.set_groups("X25519MLKEM768:X25519")
go(f); 
def f(c): c.set_groups("X25519")
go(f)
c=ssl.create_default_context(); print(c.get_groups())
