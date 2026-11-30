
import argparse
import socket
import time

from scapy.all import IP, TCP, UDP, ICMP, sr1


def get_as(ip):
    try:
        s = socket.create_connection(("whois.cymru.com", 43), timeout=3)
        s.settimeout(3)

        s.sendall((" -v " + ip + "\n").encode())

        data = b""

        while True:
            part = s.recv(4096)

            if not part:
                break

            data += part

        s.close()

        lines = data.decode().strip().splitlines()

        if len(lines) > 1:
            return lines[1].split("|")[0].strip()

    except Exception:
        pass

    return 


def traceroute(ip, protocol, timeout, port, hops, verbose):
    for ttl in range(1, hops + 1):

        if protocol == "udp":
            packet = IP(dst=ip, ttl=ttl) / UDP(dport=port)

        else:
            packet = IP(dst=ip, ttl=ttl) / TCP(dport=port, flags="S")

        start = time.time()

        answer = sr1(packet, timeout=timeout, verbose=0)

        elapsed = (time.time() - start) * 1000

        if answer is None:
            print(f"{ttl} *")
            continue

        address = answer.src

        if verbose:
            as_number = get_as(address)
            print(f"{ttl} {address} [{as_number}] [{elapsed:.2f}, ms]")
        else:
            print(f"{ttl} {address} [{elapsed:.2f}, ms]")

        if address == ip:
            break

        if protocol == "udp":
            if answer.haslayer(ICMP):
                if answer[ICMP].type == 3 and answer[ICMP].code == 3:
                    break

        else:
            if answer.haslayer(TCP):
                break


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("-t", type=float, default=2)
    parser.add_argument("-p", type=int, default=None)
    parser.add_argument("-n", type=int, default=30)
    parser.add_argument("-v", action="store_true")

    parser.add_argument("ip")
    parser.add_argument("protocol", choices=["tcp", "udp"])

    args = parser.parse_args()

    if args.n < 1 or args.t <= 0:
        parser.error("-n и t неотрицательные")

    if args.p is not None and not 1 <= args.p <= 65535:
        parser.error("порт неверный")

    if args.p is None:
        if args.protocol == "tcp":
            port = 80
        else:
            port = 33434
    else:
        port = args.p

    try:
        ip = socket.gethostbyname(args.ip)

        traceroute(
            ip,
            args.protocol,
            args.t,
            port,
            args.n,
            args.v
        )

    except socket.gaierror:
        print("IP неверный")


if __name__ == "__main__":
    main()
