// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Counter (contrato INOCUO para la demo de EIP-7702)
/// @notice Solo guarda un número y lo incrementa. No tiene funciones payable,
///         no recibe ni transfiere ETH ni tokens y no hace llamadas externas.
///         Cuando una EOA delega en él (EIP-7702), el contador se guarda en el
///         almacenamiento de la propia EOA: sirve para demostrar que el código
///         delegado se ejecuta "como si fuera" la cuenta, sin mover fondos.
contract Counter {
    uint256 public number;

    event Incremented(address indexed account, uint256 newValue);

    function increment() external {
        number += 1;
        emit Incremented(address(this), number);
    }
}
