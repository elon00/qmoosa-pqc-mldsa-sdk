-- Grounded in qmoosa-pqc-mldsa-sdk (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_pqc_mldsa_sdkUnitCostWei : Nat := 100000
def qmoosa_pqc_mldsa_sdkMaxCap : Nat := 10000
def qmoosa_pqc_mldsa_sdkDecimals : Nat := 18
inductive QmoosaPqcMldsaSdkErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
