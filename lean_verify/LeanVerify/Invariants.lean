import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_mldsa_sdkSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_mldsa_sdkMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
