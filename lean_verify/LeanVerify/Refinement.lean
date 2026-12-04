import LeanVerify.Correctness
namespace LeanVerify
def qmoosa_pqc_mldsa_sdkInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (qmoosa_pqc_mldsa_sdkMint qmoosa_pqc_mldsa_sdkInit 2 (2 * qmoosa_pqc_mldsa_sdkUnitCostWei)).isSome = true := by decide
example : qmoosa_pqc_mldsa_sdkMint { qmoosa_pqc_mldsa_sdkInit with locked := 2 } 1 qmoosa_pqc_mldsa_sdkUnitCostWei = none := by decide
example : qmoosa_pqc_mldsa_sdkAcceptOwner qmoosa_pqc_mldsa_sdkInit 0 = none := by decide
end LeanVerify
