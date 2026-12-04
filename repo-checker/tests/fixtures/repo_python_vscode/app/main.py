"""Fixture inofensiva: lógica normal de la 'prueba técnica'."""


def comision(importe: float, tasa: float = 0.001) -> float:
    return round(importe * tasa, 8)


if __name__ == "__main__":
    print(comision(1500))
