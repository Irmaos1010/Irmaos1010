# FichaCoin (FCH) — A Tese das Fichas

FichaCoin é uma moeda digital de demonstração criada por Junior a partir da tese das fichas: uma ficha por vez, com hora, ligada por hash na anterior, até o limite de 21 milhões.

## O que ela faz

- **Mineração**: cria uma ficha por segundo, ligada por hash à anterior, até 21.000.000 de fichas.
- **Carteira**: cada minerador tem um endereço (ex: `FCH-379087351037737479`) e um saldo em FCH, salvo em `carteira.txt`.
- **Criptografia**: a carteira é guardada criptografada com uma senha. Sem a senha, ela não abre.
- **Transferência**: dá pra mandar FCH de uma carteira pra outra, e a transferência vira uma ficha na corrente, ligada por hash.

## Como rodar

```bash
g++ fichacoin.cpp -o fichacoin
./fichacoin
```

No menu, escolha:

- `1` — Minerar
- `2` — Transferir FCH
- `3` — Ver saldo da carteira

As fichas mineradas ficam salvas em `fichacoin.txt` e a carteira em `carteira.txt`. Se fechar e abrir de novo, o programa carrega a corrente e a carteira e continua de onde parou.

## Aviso honesto

A FichaCoin é uma demonstração da lógica da blockchain, não uma moeda listada em corretora e sem valor de mercado. A cifra da carteira é simples, de demonstração, no mesmo espírito da tese.
