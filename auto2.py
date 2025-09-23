import requests
import threading
import time
from queue import Queue
import socket
import socks  # pip install PySocks

# Nhập file proxy hoặc URL raw
INPUT_SOURCE = input("Nhập file proxy hoặc URL raw: ").strip()
OUTPUT_FILE = "proxyvn.txt"
MIN_MS = 100
MAX_MS = 200
NUM_THREADS = 20
TARGET_COUNT = int(input("Nhập số proxy VN muốn lấy: "))

# Server VN để test proxy
TEST_HOST = "lightsmp.asia"
TEST_PORT = 25565
TIMEOUT = 2  # giây

def load_proxies(source):
    if source.startswith("http"):
        print(f"[LOG] Đang tải proxy từ URL: {source}")
        resp = requests.get(source)
        resp.raise_for_status()
        proxies = [line.strip() for line in resp.text.splitlines() if line.strip()]
    else:
        print(f"[LOG] Đang đọc proxy từ file: {source}")
        with open(source) as f:
            proxies = [line.strip() for line in f if line.strip()]
    # Lọc chỉ SOCKS5
    socks5_proxies = [p for p in proxies if p.lower().startswith("socks5://") or ':' in p]
    print(f"[LOG] Tổng số proxy SOCKS5 tải được: {len(socks5_proxies)}")
    return socks5_proxies

def test_socks5_proxy(proxy):
    """Kiểm tra proxy SOCKS5 có thể kết nối tới server VN không và đo latency"""
    try:
        if proxy.lower().startswith("socks5://"):
            proxy = proxy[9:]
        ip, port = proxy.split(":")
        port = int(port)
        s = socks.socksocket()
        s.set_proxy(socks.SOCKS5, ip, port)
        s.settimeout(TIMEOUT)
        start = time.time()
        s.connect((TEST_HOST, TEST_PORT))
        s.close()
        latency = (time.time() - start) * 1000  # ms
        return latency
    except:
        return None

def worker(queue, vn_proxies, lock):
    while not queue.empty() and len(vn_proxies) < TARGET_COUNT:
        proxy = queue.get()
        print(f"[LOG] Đang kiểm tra proxy SOCKS5: {proxy}")
        latency = test_socks5_proxy(proxy)
        if latency is None:
            print(f"[LOG] Proxy không phản hồi: {proxy}")
        elif MIN_MS <= latency <= MAX_MS:
            with lock:
                if len(vn_proxies) < TARGET_COUNT:
                    vn_proxies.append(proxy)
                    print(f"[VN][{int(latency)}ms] {proxy}")
        else:
            print(f"[LOG] Proxy phản hồi {int(latency)}ms ngoài {MIN_MS}-{MAX_MS}ms: {proxy}")
        queue.task_done()

def main():
    proxies = load_proxies(INPUT_SOURCE)
    queue = Queue()
    for proxy in proxies:
        queue.put(proxy)

    vn_proxies = []
    lock = threading.Lock()
    threads = []

    for _ in range(NUM_THREADS):
        t = threading.Thread(target=worker, args=(queue, vn_proxies, lock))
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    with open(OUTPUT_FILE, "w") as f:
        f.write("\n".join(vn_proxies))

    print(f"\n[LOG] Đã lấy {len(vn_proxies)} proxy SOCKS5 VN trong khoảng {MIN_MS}-{MAX_MS}ms.")
    print(f"[LOG] Đã lưu vào {OUTPUT_FILE}")

if __name__ == "__main__":
    main()
