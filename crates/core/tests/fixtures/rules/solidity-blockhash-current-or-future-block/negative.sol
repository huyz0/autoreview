contract Example {
    function observedHash() external view returns (bytes32) {
        return blockhash(block.number - 1);
    }
}
