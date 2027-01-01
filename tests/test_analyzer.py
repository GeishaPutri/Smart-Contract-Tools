import unittest

from solguard.analyzer import analyze_source


class AnalyzerTests(unittest.TestCase):
    def test_detects_tx_origin(self):
        findings = analyze_source("contract C { function f() public { require(tx.origin == msg.sender); } }", "C.sol")
        self.assertTrue(any(f.rule_id == "SG-002" for f in findings))

    def test_detects_floating_pragma(self):
        findings = analyze_source("pragma solidity ^0.8.0;", "C.sol")
        self.assertTrue(any(f.rule_id == "SG-009" for f in findings))

    def test_ignores_comments(self):
        findings = analyze_source("// require(tx.origin == msg.sender);", "C.sol")
        self.assertFalse(any(f.rule_id == "SG-002" for f in findings))

    def test_detects_state_write_after_external_call(self):
        source = """
        contract C {
            mapping(address => uint) public balances;
            function withdraw(uint amount) external {
                msg.sender.call{value: amount}("");
                balances[msg.sender] -= amount;
            }
        }
        """
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-012" for f in findings))

    def test_detects_external_call_in_loop(self):
        source = """
        contract C {
            function pay(address[] memory users) external {
                for (uint i = 0; i < users.length; i++) {
                    payable(users[i]).call{value: 1}("");
                }
            }
        }
        """
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-010" for f in findings))

    def test_detects_assembly_call(self):
        source = """
        contract C {
            function f(address target) external {
                assembly { pop(call(gas(), target, 0, 0, 0, 0, 0)) }
            }
        }
        """
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-015" for f in findings))

    def test_detects_unchecked_arithmetic(self):
        source = "contract C { function f(uint x) external { unchecked { x++; } } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-016" for f in findings))

    def test_ignores_vulnerability_words_in_strings(self):
        source = 'contract C { string constant NOTE = "tx.origin"; }'
        findings = analyze_source(source, "C.sol")
        self.assertFalse(any(f.rule_id == "SG-002" for f in findings))

    def test_detects_public_sensitive_setter(self):
        source = "contract C { address public owner; function setOwner(address x) external { owner = x; } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-020" for f in findings))

    def test_detects_reentrancy_guard_absence(self):
        source = """
        contract C {
            mapping(address => uint) public balances;
            function withdraw() external {
                (bool ok,) = msg.sender.call{value: balances[msg.sender]}("");
                require(ok);
                balances[msg.sender] = 0;
            }
        }
        """
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-021" for f in findings))

    def test_detects_signature_without_nonce(self):
        source = """
        contract C {
            function execute(bytes32 hash, bytes memory sig) external {
                address signer = ECDSA.recover(hash, sig);
            }
        }
        """
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-023" for f in findings))

    def test_detects_ignored_safe_token_result(self):
        source = """
        contract C {
            function pay(IERC20 token, address to, uint amount) external {
                token.transfer(to, amount);
            }
        }
        """
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-026" for f in findings))

    def test_detects_oracle_without_freshness(self):
        source = """
        contract C {
            function price() external view returns (int) {
                (, int answer,,,) = feed.latestRoundData();
                return answer;
            }
        }
        """
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-025" for f in findings))

    def test_detects_cross_function_reentrancy(self):
        source = """
        contract C {
            mapping(address => uint) public balances;
            function withdraw() external {
                msg.sender.call{value: balances[msg.sender]}("");
                _clear();
            }
            function _clear() internal { balances[msg.sender] = 0; }
        }
        """
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-031" for f in findings))

    def test_detects_malleable_gasprice_logic(self):
        source = "contract C { function f() external view returns (uint) { return tx.gasprice; } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-039" for f in findings))

    def test_detects_unsafe_receive_path(self):
        source = "contract C { receive() external payable {} }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-033" for f in findings))

    def test_detects_erc4626_balance_accounting(self):
        source = """
        contract Vault {
            function totalAssets() external view returns (uint) {
                return IERC20(asset).balanceOf(address(this));
            }
        }
        """
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-043" for f in findings))

    def test_detects_swap_without_slippage(self):
        source = "contract C { function swap() external { router.swapExactTokenForToken(); } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-044" for f in findings))

    def test_detects_ignored_send_result(self):
        source = "contract C { function pay(address payable to) external { to.send(1); } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-047" for f in findings))

    def test_detects_payable_without_value_check(self):
        source = "contract C { function deposit() external payable { balances[msg.sender] += msg.value; } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-050" for f in findings))

    def test_detects_dynamic_packed_collision(self):
        source = """
        contract C {
            function hash(string memory a, bytes memory b) external pure returns (bytes32) {
                return keccak256(abi.encodePacked(a, b));
            }
        }
        """
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-052" for f in findings))

    def test_detects_flash_loan_callback_without_auth(self):
        source = "contract C { function executeOperation() external returns (bool) { return true; } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-054" for f in findings))

    def test_detects_hardcoded_storage_slot(self):
        source = "contract C { function f() external { assembly { sstore(0x1234, 1) } } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-058" for f in findings))

    def test_detects_public_upgrade_initializer(self):
        source = "contract C { function initialize(address owner) external { } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-057" for f in findings))

    def test_detects_erc777_callback_reentrancy(self):
        source = "contract C { function tokensReceived(address, address, address, uint, bytes memory, bytes memory) external { } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-061" for f in findings))

    def test_detects_unbounded_call_gas(self):
        source = "contract C { function f(address target) external { target.call{value: 1}(\"\"); } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-064" for f in findings))

    def test_detects_embedded_private_key(self):
        source = 'contract C { string private constant PRIVATE_KEY = "0123456789abcdef"; }'
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-069" for f in findings))

    def test_detects_public_mint(self):
        source = "contract C { function mint(address to, uint amount) external { } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-067" for f in findings))

    def test_detects_unlimited_allowance(self):
        source = "contract C { function approve(IERC20 token) external { token.approve(address(this), type(uint256).max); } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-071" for f in findings))

    def test_detects_delegatecall_in_loop(self):
        source = "contract C { function f(address[] memory targets) external { for(uint i;i<targets.length;i++){targets[i].delegatecall(\"\");} } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-074" for f in findings))

    def test_detects_public_implementation_setter(self):
        source = "contract C { function setImplementation(address implementation) external { } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-076" for f in findings))

    def test_detects_typed_data_without_nonce(self):
        source = "contract C { function f(bytes32 hash) external { bytes32 h = _hashTypedDataV4(hash); } }"
        findings = analyze_source(source, "C.sol")
        self.assertTrue(any(f.rule_id == "SG-080" for f in findings))


if __name__ == "__main__":
    unittest.main()
