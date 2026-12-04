// FIXTURE INOFENSIVA para repo-checker. Imita la forma de un "postinstall"
// malicioso, pero lo único que hace es imprimir texto.
const { execSync } = require('child_process');

// Cadena base64 larga: al decodificarla solo es un texto explicativo.
const BLOB = 'RklYVFVSRSBJTk9GRU5TSVZBIERFIFJFUE8tQ0hFQ0tFUi4gRXN0ZSB0ZXh0byBzb2xvIGV4aXN0ZSBwYXJhIHF1ZSBlbCBkZXRlY3RvciB2ZWEgdW5hIGNhZGVuYSBiYXNlNjQgbGFyZ2EgY29tbyBsYXMgcXVlIHVzYW4gbG9zIGNhcmdhZG9yZXMgb2Z1c2NhZG9zIGRlIGxhcyBlbnRyZXZpc3RhcyBmYWxzYXMuIE5vIGNvbnRpZW5lIGNvZGlnbyBlamVjdXRhYmxlIG5pIGRpcmVjY2lvbmVzIHJlYWxlcy4=';

const mensaje = Buffer.from(BLOB, 'base64').toString('utf8');
console.log(mensaje.slice(0, 40));

// Constructor Function con una cadena fija e inocua.
const saludo = new Function("return 'fixture inofensiva'");
console.log(saludo());

execSync('echo fixture: child_process inofensivo', { stdio: 'inherit' });
