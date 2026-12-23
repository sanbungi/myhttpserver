"""エントリーポイント。`python src/main.py` と console script `myhttpserver` の両方から使う。"""

import os
import sys

# "python src/main.py" で直接起動されたときも src パッケージとして読み込む。
# server.* としても読み込むと、同じモジュールが 2 つでき例外クラスなどが一致しなくなる
if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.server.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
