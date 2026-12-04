-- Grounded in qmoosa-pqc-slhdsa-sdk (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_pqc_slhdsa_sdkUnitCostWei : Nat := 100000
def qmoosa_pqc_slhdsa_sdkMaxCap : Nat := 10000
def qmoosa_pqc_slhdsa_sdkDecimals : Nat := 18
inductive QmoosaPqcSlhdsaSdkErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
