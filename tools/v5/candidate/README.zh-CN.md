# 隔离构建 V5 研究客户端和节点

在仓库根目录运行以下命令。导出目录和归档文件均须位于仓库之外，且路径尚未使用。

~~~sh
python3 -I -B tools/v5/candidate/test_export.py -v
out=$(mktemp -d)
python3 -I -B tools/v5/candidate/export.py "$out/source" --archive "$out/source.tar.gz"
tar -xzf "$out/source.tar.gz" -C "$out"
cd "$out/rld-v5-candidate"
python3 -I -B build.py --check-only
python3 -I -B build.py
target/release/rld profile
target/release/rld node status --help
target/release/rld node serve --help
~~~

两个入口共用一个二进制。客户端使用固定证书和指纹，服务端需要显式指定本地状态、配置及传输密钥。无参数启动只显示用法。旧主链配置、已有账本和外部证明器不参与本试验。

源码包独立于原仓库，未打包 Rust 工具链或依赖缓存。使用 Linux、Python 3.11 以上、Rust 1.98.0 及本机 C/C++ 编译环境。首次构建按锁文件获取依赖，已有完整缓存时可使用 `--offline`。默认构建命令为 `cargo build --release --locked -p rld --bin rld`，输出目录固定在导出树的 `target` 下。脚本在构建前后校验源文件、协议绑定和依赖锁。电路锁仅供复用配置检查，未纳入客户端编译。应通过独立可信渠道核对归档 SHA-256，包内检查无法认证发布者或构建环境。

## 在本机检查认证行为

使用 Python 和命令行工具均支持 OpenSSL 3.5 以上的环境，并在源码树之外建立 Python 虚拟环境。

~~~sh
python3 -m venv "$out/venv"
"$out/venv/bin/python" -m pip install -r tools/v5/requirements.txt
"$out/venv/bin/python" -I -B build.py --bin-dir target/release --validators 1
"$out/venv/bin/python" -I -B build.py --bin-dir target/release --validators 4
~~~

`--bin-dir` 仅用于已有可信二进制，输出会标记 `built_here=false`。省略该参数即可在检查前构建。测试用临时目录启动验证者和一个观察者，核验完整库存、签名及零发行状态。TLS 1.3 要求 X25519MLKEM768 和 ML-DSA-65。检查覆盖错误指纹、缺失证书、明文连接、仅支持 RSA 或仅支持传统密钥交换的两端。归档中 `tools/research-vm` 沿用测试脚本的历史路径，Rust 依赖图已移除 RISC Zero 与 Ed25519。

本候选使用分段全数据重放。使用方仍须取得相应数据。本测试未评估简洁证明、全系统量子安全性或完整证明的成本目标。
