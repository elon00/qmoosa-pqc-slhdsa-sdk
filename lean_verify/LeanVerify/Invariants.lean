import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_slhdsa_sdkSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_slhdsa_sdkMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
