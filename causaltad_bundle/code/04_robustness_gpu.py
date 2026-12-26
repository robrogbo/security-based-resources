# Robustness table (paper Table 3 / Fig. 1). Was run on a GPU (Tesla T4), 3 seeds x 3 held-out tools.
# Output: BASE/robustness_v2.pkl and printed tables.
import os
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault('CTAD_REQUIRE_GPU', '1')
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
res_v2 = run_robustness(['chain', 'ctg', 'chain_q', 'ctg_q', 'msg'], tag='v2')
