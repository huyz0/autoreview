pragma solidity ^0.8.13;

contract Base {}

contract Derived is Base {
    uint256 public counter = 0;
}

contract Initialized {
    uint256 private setter = initialize();
    uint256 public counter = 0;

    function initialize() private returns (uint256) {
        counter = 5;
        return 1;
    }
}

contract Constants {
    bool private constant enabled = false;
}

contract DifferentValue {
    uint256 public counter = 1;
}
