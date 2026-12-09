# FichaCoin (FCH) — A Tese das Fichas

FichaCoin é uma moeda digital de demonstração criada por Junior a partir da tese das fichas: uma ficha por vez, com hora, ligada por hash na anterior, até o limite de 21 milhões.

## O que ela faz

- **Mineração**: cria uma ficha por segundo, ligada por hash à anterior, até 21.000.000 de fichas.
- **Recompensa**: cada ficha minerada paga 50 FCH no começo, e a recompensa cai pela metade a cada 2 anos (50, 25, 12, 6, 3, 1, 0), igual ao Bitcoin.
- **Hash forte**: os hashes são SHA-512 duplo, com margem extra contra força bruta quântica.
- **Conferência ao abrir**: o programa valida a corrente inteira ao abrir — se alguém adulterar o `fichacoin.txt`, ele recusa rodar e diz qual ficha quebrou. A carteira tem um código de verificação: se mexerem no arquivo dela, ela não abre.
- **Carteira**: cada minerador tem um endereço (ex: `FCH-adb0da38632c325719c22b6bbc8d1bb346534808f2e0ce397656a8224bce15ba1951f2de4b248b7d4a061a3f2deb5a27c7cb47c54ba43415ccc2aec2ac37564e`) e um saldo em FCH, salvo em `carteira.txt`.
- **Criptografia**: a carteira é guardada criptografada com uma senha. Sem a senha, ela não abre.
- **Transferência**: dá pra mandar FCH de uma carteira pra outra, e a transferência vira uma ficha na corrente, ligada por hash.
- **Corrente fechada**: só a carteira do dono, quem minerou a primeira ficha, pode minerar na corrente. Outra carteira tentando minerar é recusada, e ficha minerada por outro endereço quebra a validação ao abrir.
- **Assinaturas digitais baseadas em hash (Winternitz/WOTS)**: usando só o SHA-512, resistentes a computador quântico na mesma família do SHRINCS. A semente secreta fica na carteira; cada assinatura usa uma chave de uso único e revela a próxima chave pública. Toda transferência é assinada, e na mineração uma ficha de conferência a cada 100 fichas (checkpoint) é assinada, ancorando todas as anteriores. A conferência ao abrir verifica também as assinaturas: assinatura adulterada ou feita com outra chave quebra a corrente.
- **Rede entre computadores**: um nó serve a corrente (menu `4`, porta 21021) e outro sincroniza com ele (menu `5`), recebendo só as fichas que faltam e conferindo tudo — hashes, ligações, dono e assinaturas — antes de gravar. Corrente divergente ou ficha adulterada é recusada. Um computador conferindo o outro, como na tese.
- **Nós-semente e troca de endereços**: igual aos seeds do Bitcoin, o programa tem uma lista de nós-semente no código e guarda os nós que conhece em `nos.txt`. Os nós trocam endereços entre si: quem sincroniza aprende os nós do outro, e quem serve registra quem sincronizou. Na opção `5`, só apertar Enter faz o programa procurar a rede sozinho nos nós conhecidos e nos nós-semente.

## Como rodar

```bash
g++ fichacoin.cpp -o fichacoin
./fichacoin
```

No menu, escolha:

- `1` — Minerar
- `2` — Transferir FCH
- `3` — Ver saldo da carteira
- `4` — Servir a rede (outros nós sincronizam com este)
- `5` — Sincronizar com outro computador

As fichas mineradas ficam salvas em `fichacoin.txt` e a carteira em `carteira.txt`. Se fechar e abrir de novo, o programa carrega a corrente e a carteira e continua de onde parou.

## Aviso honesto

A FichaCoin é uma demonstração da lógica da blockchain, não uma moeda listada em corretora e sem valor de mercado. A cifra da carteira é simples, de demonstração, no mesmo espírito da tese.
