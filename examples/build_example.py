#!/usr/bin/env python3
"""Build a synthetic 1CV8Clst.lst for demos and tests (no real data)."""
import base64
import sys

from Cryptodome.Cipher import AES

KEY = bytes.fromhex("7D5A39D625A10A476FAD6AB519C4E092")
IV = bytes.fromhex("6D4A7FD2C4A791B48E4296A6B3CF765D")


def enc(plain: str) -> str:
    raw = plain.encode("utf-8")
    raw += b"\x00" * (-len(raw) % 16)
    return base64.b64encode(AES.new(KEY, AES.MODE_CBC, IV).encrypt(raw)).decode()


BASES = [
    ("11111111-1111-4111-8111-111111111111", "Demo_Accounting", "demo accounting",
     "MSSQLServer", "localhost", "Demo_Accounting", "sa",
     '1234567,"Demo-Pa55w0rd"'),
    ("22222222-2222-4222-8222-222222222222", "Demo_HR", "demo hr",
     "MSSQLServer", "localhost", "Demo_HR", "", ""),
    ("33333333-3333-4333-8333-333333333333", "Demo_Trade", "demo trade",
     "MSSQLServer", "localhost", "Demo_Trade", "sa",
     '7654321,"An0ther-Demo!"'),
]

HEAD = '''{0,
{dc305485-7f35-48f8-af8b-38fea06b54e0,"Local cluster",1541,"DEMO-1C",0,0,34000,10,0,0,0,
{1,
{"DEMO-1C",1541}
},1,0,1,0},
{3,'''

TAIL = '''},
{1,
{7930a654-9c20-4bf0-9c3d-0e07d8d5491a,"DEMO-1C",1,0,1000,0058ddf0-eef7-43a2-8b95-3fcd5361a6eb,0}
},
{0},
{1,
{0058ddf0-eef7-43a2-8b95-3fcd5361a6eb,"Central server",1540,"DEMO-1C",1,
{1,
{1560,1591}
},"","",0,0,8,256,1000,1,0,1,0,1,1541,0,0,300,"",""}
},
{1,
{f0b4efb5-4ff3-4161-b94e-77bfa4aaf4b8,"Cluster manager","DEMO-1C",1,1,0058ddf0-eef7-43a2-8b95-3fcd5361a6eb,""}
},
{0},
{0},
{0},
{0},
{0}
}
'''


def build(path):
    out = [HEAD]
    for guid, name, descr, dbms, srv, db, user, plain in BASES:
        pwd64 = enc(plain) if plain else ""
        out.append(
            f'\n{{{guid},"{name}","{descr}","{dbms}","{srv}","{db}","{user}","{pwd64}",'
            f'"DB={db};DBMS={dbms};DBSrvr={srv};DBUID={user};Locale=en_US;Ref={db};Srvr=DEMO-1C",0,\n'
            '{0,00010101000000,00010101000000,"","","",0},1,1,"",0,"","",1000,0,0,0,0,0,0,0,0}'
        )
    out.append(TAIL)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(out))
    return path


if __name__ == "__main__":
    print(build(sys.argv[1] if len(sys.argv) > 1 else "example_1CV8Clst.lst"))
