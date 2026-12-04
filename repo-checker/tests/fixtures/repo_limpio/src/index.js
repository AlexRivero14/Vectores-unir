// Fixture inofensiva: calcula el precio medio de una lista de órdenes.
function precioMedio(ordenes) {
  if (ordenes.length === 0) return 0;
  const total = ordenes.reduce((acc, o) => acc + o.precio * o.cantidad, 0);
  const unidades = ordenes.reduce((acc, o) => acc + o.cantidad, 0);
  return total / unidades;
}

module.exports = { precioMedio };

if (require.main === module) {
  console.log(precioMedio([{ precio: 10, cantidad: 2 }, { precio: 13, cantidad: 1 }]));
}
