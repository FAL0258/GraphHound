cd /home/kali/hunxiang
. ./venv/bin/activate
python3 -m benchmark_platform.server \
 --benchmark-folder ./challenges \
 --port 8088 \
 --public-accessible-host localhost
