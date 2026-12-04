import LeanVerify.Invariants
namespace LeanVerify
theorem qmoosa_pqc_mldsa_sdk_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : qmoosa_pqc_mldsa_sdkMint st amt val = none := by
  simp [qmoosa_pqc_mldsa_sdkMint, hLock]

theorem qmoosa_pqc_mldsa_sdk_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * qmoosa_pqc_mldsa_sdkUnitCostWei) : qmoosa_pqc_mldsa_sdkMint st amt val = none := by
  unfold qmoosa_pqc_mldsa_sdkMint
  simp [Nat.not_le_of_lt hUnder]

theorem qmoosa_pqc_mldsa_sdk_zero_owner_rejected (st : ContractState) :
    qmoosa_pqc_mldsa_sdkAcceptOwner st 0 = none := by
  simp [qmoosa_pqc_mldsa_sdkAcceptOwner]
end LeanVerify
