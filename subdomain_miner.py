#!/usr/bin/env python3
"""
子域挖掘机 - Subdomain Miner
基于字典扫描、DNS暴力破解、证书透明度日志、搜索引擎等手段批量发现子域名
结果按状态码分色高亮显示
"""

import argparse
import concurrent.futures
import dns.resolver
import json
import os
import re
import sys
import urllib.request
import urllib.parse
import urllib.error
import threading
from collections import defaultdict
from datetime import datetime

# ============ 颜色输出 ============
class Color:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    # 背景色
    BG_RED    = "\033[41m"
    BG_GREEN  = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE   = "\033[44m"

def color_text(text, *colors):
    return "".join(colors) + str(text) + Color.RESET

# ============ HTTP 状态码颜色映射 ============
STATUS_COLORS = {
    # 2xx 成功 - 绿色
    200: Color.GREEN,
    201: Color.GREEN,
    202: Color.GREEN,
    204: Color.GREEN,
    # 3xx 重定向 - 黄色
    301: Color.YELLOW,
    302: Color.YELLOW,
    304: Color.YELLOW,
    307: Color.YELLOW,
    308: Color.YELLOW,
    # 4xx 客户端错误 - 红色
    400: Color.RED,
    401: Color.RED,
    403: Color.MAGENTA,  # 403 可能子域名存在但禁止访问
    404: Color.RED,
    405: Color.RED,
    408: Color.RED,
    429: Color.YELLOW,
    # 5xx 服务端错误 - 蓝色
    500: Color.BLUE,
    501: Color.BLUE,
    502: Color.BLUE,
    503: Color.BLUE,
    504: Color.BLUE,
}

def status_color(code):
    if code in STATUS_COLORS:
        return STATUS_COLORS[code]
    if 200 <= code < 300:
        return Color.GREEN
    if 300 <= code < 400:
        return Color.YELLOW
    if 400 <= code < 500:
        return Color.RED
    if 500 <= code < 600:
        return Color.BLUE
    return Color.WHITE


# ============ 实时结果写入器 ============
class RealTimeWriter:
    """线程安全的实时结果写入器，发现成功子域名立即写入文件"""

    def __init__(self, domain, output_dir="output"):
        os.makedirs(output_dir, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        base = domain.replace(".", "_")
        self.txt_path = os.path.join(output_dir, f"{base}_{ts}.txt")
        self.json_path = os.path.join(output_dir, f"{base}_{ts}.json")
        self._lock = threading.Lock()
        self._results = {}
        # 写入文件头
        with open(self.txt_path, "w", encoding="utf-8") as f:
            f.write(f"# 子域挖掘机扫描结果 - {domain}\n")
            f.write(f"# 扫描时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"# 格式: 子域名\\t状态码\\tIP地址\\t发现时间\n\n")
        print(color_text(f"  [✓] 实时结果文件: {self.txt_path}", Color.GREEN))

    def write(self, subdomain, ips, status=None):
        """写入一条成功发现的结果"""
        with self._lock:
            now = datetime.now().strftime("%H:%M:%S")
            status_str = str(status) if status else "DNS_ONLY"
            ips_str = ", ".join(ips) if ips else ""
            self._results[subdomain] = {"ips": ips, "status": status}
            with open(self.txt_path, "a", encoding="utf-8") as f:
                f.write(f"{subdomain}\t{status_str}\t{ips_str}\t{now}\n")

    def write_json(self):
        """扫描结束后写入完整JSON"""
        with self._lock:
            with open(self.json_path, "w", encoding="utf-8") as f:
                json.dump(self._results, f, indent=2, ensure_ascii=False)
        print(color_text(f"  [✓] JSON已保存: {self.json_path}", Color.GREEN))
        return self.txt_path, self.json_path

    @property
    def results(self):
        return self._results


# ============ ICP 备案查询 ============
def query_icp(domain, timeout=10):
    """通过接口盒子免费API查询域名ICP备案信息"""
    url = "https://cn.apihz.cn/api/wangzhan/icp.php"
    params = {
        "id": "88888888",
        "key": "88888888",
        "domain": domain,
    }
    try:
        req_url = f"{url}?id={params['id']}&key={params['key']}&domain={domain}"
        req = urllib.request.Request(req_url, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        })
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("code") == 200:
                return {
                    "type": data.get("type", ""),
                    "icp": data.get("icp", ""),
                    "unit": data.get("unit", ""),
                    "domain": data.get("domain", ""),
                    "time": data.get("time", ""),
                }
            else:
                return {"error": data.get("msg", "查询失败")}
    except Exception as e:
        return {"error": str(e)}


# ============ 企业基本信息查询 ============
def query_company(company_name, timeout=10):
    """通过接口盒子免费API查询企业基本信息（法人、注册资本等）"""
    url = "https://cn.apihz.cn/api/gongshang/baseinfo.php"
    try:
        req_url = f"{url}?id=88888888&key=88888888&keyword={urllib.parse.quote(company_name)}"
        req = urllib.request.Request(req_url, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        })
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("code") == 200:
                info = data.get("data", {})
                return {
                    "name": info.get("name", ""),
                    "legalPerson": info.get("legalPerson", ""),
                    "regCap": info.get("regCap", ""),
                    "startDate": info.get("startDate", ""),
                    "status": info.get("status", ""),
                    "type": info.get("type", ""),
                    "creditNo": info.get("creditNo", ""),
                    "org": info.get("org", ""),
                    "termStart": info.get("termStart", ""),
                    "termEnd": info.get("termEnd", ""),
                    "scope": info.get("scope", ""),
                }
            else:
                return {"error": data.get("msg", "查询失败")}
    except Exception as e:
        return {"error": str(e)}


# ============ 企业联系方式查询 ============
def query_company_contact(company_name, timeout=10):
    """通过接口盒子免费API查询企业联系方式"""
    url = "https://cn.apihz.cn/api/gongshang/contact.php"
    try:
        req_url = f"{url}?id=88888888&key=88888888&keyword={urllib.parse.quote(company_name)}"
        req = urllib.request.Request(req_url, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        })
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("code") == 200:
                info = data.get("data", {})
                return {
                    "phone": info.get("phone", ""),
                    "email": info.get("email", ""),
                    "website": info.get("website", ""),
                    "address": info.get("address", ""),
                }
            else:
                return {"error": data.get("msg", "查询失败")}
    except Exception as e:
        return {"error": str(e)}


# ============ 备案信息展示 ============
def print_icp_info(icp_data, company_data=None, contact_data=None):
    """打印备案和企业信息"""
    print("\n" + "=" * 70)
    print(color_text("  域名备案 & 企业信息", Color.BOLD, Color.CYAN))
    print("=" * 70)

    if icp_data and "error" not in icp_data:
        print(f"\n  {color_text('--- ICP 备案 ---', Color.BOLD, Color.GREEN)}")
        print(f"  {color_text('备案主体:', Color.YELLOW)} {icp_data.get('unit', 'N/A')}")
        print(f"  {color_text('主体性质:', Color.YELLOW)} {icp_data.get('type', 'N/A')}")
        print(f"  {color_text('备案号:', Color.YELLOW)} {icp_data.get('icp', 'N/A')}")
        print(f"  {color_text('备案域名:', Color.YELLOW)} {icp_data.get('domain', 'N/A')}")
        print(f"  {color_text('审核时间:', Color.YELLOW)} {icp_data.get('time', 'N/A')}")
    else:
        err = icp_data.get("error", "未知") if icp_data else "未查询"
        print(f"\n  {color_text(f'[!] ICP备案查询失败: {err}', Color.RED)}")

    if company_data and "error" not in company_data:
        print(f"\n  {color_text('--- 企业工商 ---', Color.BOLD, Color.GREEN)}")
        print(f"  {color_text('公司名称:', Color.YELLOW)} {company_data.get('name', 'N/A')}")
        print(f"  {color_text('法定代表人:', Color.YELLOW)} {company_data.get('legalPerson', 'N/A')}")
        print(f"  {color_text('注册资本:', Color.YELLOW)} {company_data.get('regCap', 'N/A')}")
        print(f"  {color_text('成立日期:', Color.YELLOW)} {company_data.get('startDate', 'N/A')}")
        print(f"  {color_text('经营状态:', Color.YELLOW)} {company_data.get('status', 'N/A')}")
        print(f"  {color_text('企业类型:', Color.YELLOW)} {company_data.get('type', 'N/A')}")
        print(f"  {color_text('统一信用代码:', Color.YELLOW)} {company_data.get('creditNo', 'N/A')}")
        scope = company_data.get('scope', '')
        if scope and len(scope) > 100:
            scope = scope[:100] + "..."
        print(f"  {color_text('经营范围:', Color.YELLOW)} {scope or 'N/A'}")
    elif company_data:
        err = company_data.get("error", "未知")
        print(f"\n  {color_text(f'[!] 企业信息查询失败: {err}', Color.RED)}")

    if contact_data and "error" not in contact_data:
        print(f"\n  {color_text('--- 联系方式 ---', Color.BOLD, Color.GREEN)}")
        print(f"  {color_text('电话:', Color.YELLOW)} {contact_data.get('phone', 'N/A') or 'N/A'}")
        print(f"  {color_text('邮箱:', Color.YELLOW)} {contact_data.get('email', 'N/A') or 'N/A'}")
        print(f"  {color_text('网址:', Color.YELLOW)} {contact_data.get('website', 'N/A') or 'N/A'}")
        print(f"  {color_text('地址:', Color.YELLOW)} {contact_data.get('address', 'N/A') or 'N/A'}")
    elif contact_data:
        err = contact_data.get("error", "未知")
        print(f"\n  {color_text(f'[!] 联系方式查询失败: {err}', Color.RED)}")

    print("-" * 70 + "\n")


# ============ 子域名字典加载 ============
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_WORDLIST = os.path.join(SCRIPT_DIR, "subdomains.txt")

def load_wordlist(path):
    words = []
    if not os.path.isfile(path):
        print(color_text(f"[!] 字典文件不存在: {path}", Color.YELLOW))
        return words
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip()
            if w and not w.startswith("#"):
                words.append(w)
    return words


# ============ DNS 解析 ============
def dns_resolve(subdomain, record_type="A", timeout=3):
    """解析子域名DNS记录，返回IP列表"""
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
        answers = resolver.resolve(subdomain, record_type)
        return [str(rdata) for rdata in answers]
    except Exception:
        return []


# ============ HTTP 探测 ============
def http_probe(hostname, timeout=5, follow_redirects=False):
    """对子域名发起HTTP请求，返回状态码"""
    for scheme in ("https", "http"):
        url = f"{scheme}://{hostname}"
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            }, method="HEAD")
            if follow_redirects:
                opener = urllib.request.build_opener(urllib.request.HTTPRedirectHandler)
            else:
                class NoRedirect(urllib.request.HTTPRedirectHandler):
                    def redirect_request(self, req, fp, code, msg, headers, newurl):
                        return None
                opener = urllib.request.build_opener(NoRedirect)
            resp = opener.open(req, timeout=timeout)
            return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            continue
    return None


# ============ 证书透明度日志查询 (crt.sh) ============
def crtsh_search(domain):
    """通过 crt.sh 证书透明度日志发现子域名"""
    subdomains = set()
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            for entry in data:
                name = entry.get("name_value", "")
                for n in name.split("\n"):
                    n = n.strip().lower()
                    if n.endswith(f".{domain}") or n == domain:
                        # 去掉通配符
                        n = n.replace("*.", "")
                        subdomains.add(n)
    except Exception as e:
        print(color_text(f"  [crt.sh] 查询失败: {e}", Color.YELLOW))
    return subdomains


# ============ DNS 区域传送尝试 ============
def dns_zone_transfer(domain):
    """尝试DNS区域传送获取子域名"""
    subdomains = set()
    try:
        # 获取NS记录
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        ns_answers = resolver.resolve(domain, "NS")
        for ns in ns_answers:
            ns_host = str(ns).rstrip(".")
            try:
                # 尝试区域传送
                zone = dns.zone.from_xfr(dns.query.xfr(ns_host, domain, timeout=5))
                for name, _ in zone.nodes.items():
                    subdomain = f"{name}.{domain}" if str(name) != "@" else domain
                    subdomains.add(subdomain)
            except Exception:
                pass
    except Exception:
        pass
    return subdomains


# ============ 暴力破解 / 字典扫描 ============
def brute_force(domain, wordlist, threads=20, timeout=3, writer=None):
    """使用字典暴力破解子域名"""
    found = {}  # subdomain -> [ips]

    def check(sub):
        full = f"{sub}.{domain}"
        ips = dns_resolve(full, timeout=timeout)
        if ips:
            return (full, ips)
        return None

    total = len(wordlist)
    done = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(check, w): w for w in wordlist}
        for future in concurrent.futures.as_completed(futures):
            done += 1
            result = future.result()
            if result:
                sub, ips = result
                found[sub] = ips
                print(f"\r  " + color_text(f"[+] 发现: {sub} -> {', '.join(ips)}", Color.GREEN, Color.BOLD))
                # 实时写入文件
                if writer:
                    writer.write(sub, ips, status=None)
            # 进度条
            pct = done * 100 // total
            bar = "█" * (pct // 2) + "░" * (50 - pct // 2)
            sys.stdout.write(f"\r  进度: [{bar}] {pct}% ({done}/{total})")
            sys.stdout.flush()

    print()  # 换行
    return found


# ============ 结果展示 ============
def print_results(results, domain):
    """分色打印扫描结果"""
    print("\n" + "=" * 70)
    print(color_text(f"  扫描结果汇总 - {domain}", Color.BOLD, Color.CYAN))
    print("=" * 70)

    # 按状态码分组
    groups = defaultdict(list)
    for sub, info in results.items():
        groups[info["status"]].append((sub, info))

    # 先打印成功的
    for status in sorted(groups.keys(), key=lambda s: s if s is not None else -1):
        items = groups[status]
        c = status_color(status) if status else Color.RED
        label = f"HTTP {status}" if status else "DNS Only"
        print(f"\n  {color_text(f'--- {label} ({len(items)}个) ---', c, Color.BOLD)}")
        for sub, info in items:
            ips_str = ", ".join(info.get("ips", []))
            if status and 200 <= status < 300:
                line = color_text(f"  [✓] {sub}", Color.GREEN, Color.BOLD)
            elif status and 300 <= status < 400:
                line = color_text(f"  [→] {sub}", Color.YELLOW)
            elif status == 403:
                line = color_text(f"  [!] {sub}", Color.MAGENTA)
            elif status and 400 <= status < 500:
                line = color_text(f"  [✗] {sub}", Color.RED)
            elif status and 500 <= status < 600:
                line = color_text(f"  [⚠] {sub}", Color.BLUE)
            else:
                line = color_text(f"  [?] {sub}", Color.CYAN)

            if ips_str:
                line += color_text(f"  ({ips_str})", Color.WHITE)
            if status:
                line += color_text(f"  [HTTP {status}]", c)
            print(line)

    # 统计
    total = len(results)
    alive = sum(1 for v in results.values() if v["status"] and 200 <= v["status"] < 400)
    errors = sum(1 for v in results.values() if v["status"] and v["status"] >= 400)
    dns_only = sum(1 for v in results.values() if not v["status"])

    print("\n" + "-" * 70)
    print(f"  总计: {total}  |  "
          + color_text(f"存活: {alive}", Color.GREEN)
          + f"  |  "
          + color_text(f"错误: {errors}", Color.RED)
          + f"  |  "
          + color_text(f"仅DNS: {dns_only}", Color.CYAN))
    print("-" * 70 + "\n")


# ============ 帮助信息 ============
HELP_TEXT = """
子域挖掘机 - 使用说明
====================

扫描阶段:
  [1] 证书透明度  - 通过 crt.sh 查询公开SSL证书日志，被动发现子域名
  [2] DNS区域传送  - 尝试AXFR区域传送，一次获取全部DNS记录
  [3] 字典暴力破解  - 用字典 + 并发DNS解析，主动发现子域名
  [4] HTTP状态探测  - 对所有发现子域名发起HTTP请求获取状态码

实时输出:
  扫描过程中，成功的子域名实时写入 output/域名_时间戳.txt
  扫描结束后，自动生成完整JSON文件 output/域名_时间戳.json
  文件格式: 子域名  状态码  IP地址  发现时间

颜色说明:
  绿色   2xx 成功 (子域名存活)
  黄色   3xx 重定向 (301/302等)
  品红   403 禁止访问 (子域名可能存在但限制访问)
  红色   4xx 客户端错误 (400/404等)
  蓝色   5xx 服务端错误 (500/502/503等)
  青色   仅DNS解析成功但无HTTP响应

线程配置:
  --dns-threads    DNS暴力破解阶段并发数 (默认50，影响扫描速度)
  --http-threads   HTTP探测阶段并发数 (默认20，过高可能触发限流)
  -t / --threads   全局默认线程数 (同时设置以上两项)

使用示例:
  # 基本扫描
  python3 subdomain_miner.py example.com

  # 高速扫描 (更多线程)
  python3 subdomain_miner.py example.com -t 100

  # 精细控制各阶段线程
  python3 subdomain_miner.py example.com --dns-threads 80 --http-threads 30

  # 跳过某些阶段
  python3 subdomain_miner.py example.com --no-crtsh --no-zone

  # 仅暴力破解 + DNS解析 (跳过HTTP探测，速度最快)
  python3 subdomain_miner.py example.com --no-http --dns-threads 100

  # 自定义字典
  python3 subdomain_miner.py example.com -w /path/to/wordlist.txt

  # 自定义输出目录
  python3 subdomain_miner.py example.com -o results/

  # 调整超时
  python3 subdomain_miner.py example.com --timeout 10 --dns-timeout 5

备案查询:
  --icp            查询域名ICP备案信息（备案号/主体/审核时间）
  --company        查询备案企业工商信息（法人/注册资本/联系方式等）
                   注：使用接口盒子免费API，公共KEY有频次限制
                   建议注册获取独立ID/KEY后修改源码

使用示例:
  # 查询域名备案
  python3 subdomain_miner.py example.com --icp

  # 查询备案企业详细信息
  python3 subdomain_miner.py example.com --icp --company

  # 仅查询备案（跳过扫描）
  python3 subdomain_miner.py example.com --icp --no-brute --no-crtsh --no-zone --no-http
"""

# ============ 主流程 ============
def main():
    banner = r"""
    ╔══════════════════════════════════════════════╗
    ║         子 域 挖 掘 机  v1.0                ║
    ║       Subdomain Miner / Enumerator          ║
    ╚══════════════════════════════════════════════╝
    """
    print(color_text(banner, Color.CYAN, Color.BOLD))

    parser = argparse.ArgumentParser(
        prog="subdomain_miner",
        description="子域挖掘机 - 批量子域名扫描工具",
        epilog=HELP_TEXT,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("domain", nargs="?", help="目标域名，如 example.com")
    parser.add_argument("-w", "--wordlist", default=DEFAULT_WORDLIST,
                        help="子域名字典文件路径 (默认: subdomains.txt)")
    # 线程配置
    thread_group = parser.add_argument_group("线程配置")
    thread_group.add_argument("-t", "--threads", type=int, default=0,
                              help="全局默认线程数，同时设置DNS和HTTP线程 (默认: 50/20)")
    thread_group.add_argument("--dns-threads", type=int, default=50,
                              help="DNS暴力破解阶段并发线程数 (默认50)")
    thread_group.add_argument("--http-threads", type=int, default=20,
                              help="HTTP探测阶段并发线程数 (默认20)")
    # 超时配置
    timeout_group = parser.add_argument_group("超时配置")
    timeout_group.add_argument("--timeout", type=int, default=5,
                               help="HTTP请求超时秒数 (默认5)")
    timeout_group.add_argument("--dns-timeout", type=int, default=3,
                               help="DNS解析超时秒数 (默认3)")
    # 阶段控制
    stage_group = parser.add_argument_group("阶段控制")
    stage_group.add_argument("--no-crtsh", action="store_true",
                             help="跳过crt.sh证书透明度查询")
    stage_group.add_argument("--no-zone", action="store_true",
                             help="跳过DNS区域传送尝试")
    stage_group.add_argument("--no-http", action="store_true",
                             help="跳过HTTP状态探测 (仅DNS解析，速度更快)")
    stage_group.add_argument("--no-brute", action="store_true",
                             help="跳过字典暴力破解")
    # 输出配置
    output_group = parser.add_argument_group("输出配置")
    output_group.add_argument("-o", "--output", default="output",
                              help="结果输出目录 (默认output)")
    # 备案查询
    info_group = parser.add_argument_group("备案查询")
    info_group.add_argument("--icp", action="store_true",
                            help="查询域名ICP备案信息")
    info_group.add_argument("--company", action="store_true",
                            help="查询备案企业工商信息（法人/注册资本/联系方式等）")
    args = parser.parse_args()

    # 全局线程数覆盖
    if args.threads > 0:
        args.dns_threads = args.threads
        args.http_threads = args.threads

    # 交互式输入
    if not args.domain:
        args.domain = input(color_text("请输入目标域名 (如 example.com): ", Color.CYAN)).strip()
        if not args.domain:
            print(color_text("[!] 域名不能为空", Color.RED))
            sys.exit(1)

    # 清理域名
    domain = args.domain.strip().lower()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.split("/")[0]
    domain = domain.split(":")[0]

    print(color_text(f"\n[*] 目标域名: {domain}", Color.BOLD, Color.CYAN))
    print(color_text(f"[*] 线程配置: DNS={args.dns_threads}, HTTP={args.http_threads}", Color.CYAN))
    print(color_text(f"[*] 超时配置: DNS={args.dns_timeout}s, HTTP={args.timeout}s", Color.CYAN))

    # 初始化实时写入器
    writer = RealTimeWriter(domain, args.output)

    # 收集所有子域名
    all_subdomains = set()
    all_subdomains.add(domain)  # 主域名本身

    # ---- 1. 证书透明度 ----
    if not args.no_crtsh:
        print(color_text("[1/4] 证书透明度日志查询 (crt.sh)...", Color.BOLD, Color.YELLOW))
        crtsh_subs = crtsh_search(domain)
        if crtsh_subs:
            print(color_text(f"  [+] crt.sh 发现 {len(crtsh_subs)} 个子域名", Color.GREEN))
            all_subdomains.update(crtsh_subs)
        else:
            print(color_text("  [-] crt.sh 未发现新子域名", Color.YELLOW))

    # ---- 2. DNS区域传送 ----
    if not args.no_zone:
        print(color_text("[2/4] DNS区域传送尝试...", Color.BOLD, Color.YELLOW))
        zone_subs = dns_zone_transfer(domain)
        if zone_subs:
            print(color_text(f"  [+] 区域传送发现 {len(zone_subs)} 个子域名!", Color.GREEN, Color.BOLD))
            all_subdomains.update(zone_subs)
        else:
            print(color_text("  [-] 区域传送未成功 (通常已禁用)", Color.YELLOW))

    # ---- 3. 字典暴力破解 ----
    if not args.no_brute:
        print(color_text("[3/4] 字典暴力破解...", Color.BOLD, Color.YELLOW))
        wordlist = load_wordlist(args.wordlist)
        if wordlist:
            print(f"  字典: {args.wordlist} ({len(wordlist)} 条)")
            brute_results = brute_force(domain, wordlist, threads=args.dns_threads, timeout=args.dns_timeout, writer=writer)
            all_subdomains.update(brute_results.keys())
        else:
            print(color_text("  [!] 字典为空，跳过暴力破解", Color.RED))

    # ---- 4. HTTP 探测 ----
    results = {}
    if not args.no_http:
        print(color_text("[4/4] HTTP 状态探测...", Color.BOLD, Color.YELLOW))
        subs_to_probe = sorted(all_subdomains)
        total = len(subs_to_probe)
        done = 0

        def probe_sub(sub):
            ips = dns_resolve(sub, timeout=args.dns_timeout)
            status = http_probe(sub, timeout=args.timeout) if ips else None
            return (sub, ips, status)

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.http_threads) as executor:
            futures = {executor.submit(probe_sub, s): s for s in subs_to_probe}
            for future in concurrent.futures.as_completed(futures):
                done += 1
                sub, ips, status = future.result()
                results[sub] = {"ips": ips, "status": status}

                # 实时输出
                if status and 200 <= status < 300:
                    print(color_text(f"  [✓] {sub} -> HTTP {status}", Color.GREEN, Color.BOLD))
                    writer.write(sub, ips, status)
                elif status and 300 <= status < 400:
                    print(color_text(f"  [→] {sub} -> HTTP {status} (重定向)", Color.YELLOW))
                    writer.write(sub, ips, status)
                elif status == 403:
                    print(color_text(f"  [!] {sub} -> HTTP 403 (禁止访问，可能存在)", Color.MAGENTA))
                    writer.write(sub, ips, status)
                elif status and 400 <= status < 500:
                    c = STATUS_COLORS.get(status, Color.RED)
                    print(color_text(f"  [✗] {sub} -> HTTP {status}", c))
                elif status and 500 <= status < 600:
                    print(color_text(f"  [⚠] {sub} -> HTTP {status} (服务端错误)", Color.BLUE))
                elif ips:
                    print(color_text(f"  [?] {sub} -> 仅DNS解析 ({', '.join(ips)})", Color.CYAN))
                    writer.write(sub, ips, None)

                pct = done * 100 // total if total else 0
                sys.stdout.write(f"\r  探测进度: {done}/{total} ({pct}%)")
                sys.stdout.flush()
        print()
    else:
        # 仅DNS
        for sub in sorted(all_subdomains):
            ips = dns_resolve(sub, timeout=args.dns_timeout)
            results[sub] = {"ips": ips, "status": None}

    # ---- 结果展示 ----
    print_results(results, domain)

    # ---- 备案查询 ----
    if args.icp or args.company:
        print(color_text("\n[*] 正在查询备案信息...", Color.BOLD, Color.YELLOW))
        icp_data = query_icp(domain)
        company_data = None
        contact_data = None
        if args.company and icp_data and "error" not in icp_data:
            unit = icp_data.get("unit", "")
            if unit:
                print(color_text(f"[*] 查询企业: {unit}", Color.CYAN))
                company_data = query_company(unit)
                contact_data = query_company_contact(unit)
        print_icp_info(icp_data, company_data, contact_data)

    # ---- 写入完整JSON ----
    writer.write_json()
    print(color_text(f"[*] 扫描完成! 结果文件: {writer.txt_path}", Color.BOLD, Color.GREEN))


if __name__ == "__main__":
    main()
