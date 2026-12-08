// FichaCoin (FCH) — A Tese das Fichas — Junior
// Uma ficha por vez, com hora, ligada por hash na anterior.
// Limite: 21.000.000 de fichas. Roda sem parar até o limite.
// Melhor versão: salva cada ficha em fichacoin.txt, para a
// corrente não se perder quando o programa fechar.
// Carteira: cada ficha minerada vale 50 FCH e cai na carteira
// do minerador, salva em carteira.txt.
// Recompensa: começa em 50 FCH por ficha e cai pela metade
// a cada 2 anos (50, 25, 12, 6, 3, 1, 0), igual ao Bitcoin.
// Criptografia: a carteira é guardada criptografada com uma
// senha. Só quem sabe a senha abre a carteira. É uma cifra
// simples, de demonstração, no mesmo espírito da tese.
// Transferência: dá pra mandar FCH de uma carteira pra outra.
// A transferência vira uma ficha na corrente, ligada por hash.
// Hash: SHA-256 duplo, igual ao do Bitcoin (FIPS 180-4).
// Atenção: correntes antigas, com o hash simples, não valem
// mais. Apague fichacoin.txt e carteira.txt para recomeçar.
#include <iostream>
#include <string>
#include <vector>
#include <ctime>
#include <thread>
#include <chrono>
#include <fstream>
#include <sstream>
#include <cstdint>
using namespace std;

struct Ficha {
  int id;
  string dados;
  string hora;
  string hash;
  string hashAnterior; // hash da ficha anterior
};

struct Carteira {
  string dono;     // nome do minerador
  string endereco; // endereço da carteira, ex: FCH-abc123...
  long saldo;      // saldo em FCH
};

string pegarHora() {
  time_t agora = time(nullptr);
  char buf[9];
  strftime(buf, sizeof(buf), "%H:%M:%S", localtime(&agora));
  return string(buf);
}

static inline uint32_t rotr(uint32_t x, int n) {
  return (x >> n) | (x << (32 - n));
}

// SHA-256 (FIPS 180-4). Devolve os 32 bytes do resumo.
string sha256Bytes(const string& entrada) {
  static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  };
  uint32_t h[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  };

  string msg = entrada;
  uint64_t bits = (uint64_t)entrada.size() * 8;
  msg += (char)0x80;
  while (msg.size() % 64 != 56) msg += (char)0;
  for (int i = 7; i >= 0; i--) msg += (char)((bits >> (i * 8)) & 0xff);

  for (size_t off = 0; off < msg.size(); off += 64) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
      w[i] = ((uint32_t)(unsigned char)msg[off + i * 4] << 24) |
             ((uint32_t)(unsigned char)msg[off + i * 4 + 1] << 16) |
             ((uint32_t)(unsigned char)msg[off + i * 4 + 2] << 8) |
             (uint32_t)(unsigned char)msg[off + i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      uint32_t ch = (e & f) ^ (~e & g);
      uint32_t temp1 = hh + S1 + ch + K[i] + w[i];
      uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t temp2 = S0 + maj;
      hh = g; g = f; f = e; e = d + temp1; d = c; c = b; b = a; a = temp1 + temp2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }

  string saida;
  for (int i = 0; i < 8; i++)
    for (int j = 24; j >= 0; j -= 8)
      saida += (char)((h[i] >> j) & 0xff);
  return saida;
}

// SHA-256 em hexadecimal (64 caracteres)
string sha256Hex(const string& entrada) {
  string raw = sha256Bytes(entrada);
  const char* hex = "0123456789abcdef";
  string saida;
  for (unsigned char c : raw) {
    saida += hex[c >> 4];
    saida += hex[c & 15];
  }
  return saida;
}

// Hash da ficha: SHA-256 duplo, igual ao do Bitcoin
string calcularHash(int id, string dados, string hora, string hashAnterior) {
  string tudo = to_string(id) + dados + hora + hashAnterior;
  return sha256Hex(sha256Bytes(tudo));
}

// Chave da senha: o hash da senha vira a chave da cifra
string chaveDaSenha(string senha) {
  return calcularHash(0, senha, "carteira", "0");
}

// Recompensa da mineração: começa em 50 FCH por ficha e cai
// pela metade a cada 2 anos (730 dias), contando da gênese,
// 07/12/2026, dia do lançamento. Igual ao Bitcoin.
long recompensaAtual() {
  struct tm genese = {};
  genese.tm_year = 2026 - 1900;
  genese.tm_mon = 11; // dezembro
  genese.tm_mday = 7;
  genese.tm_isdst = -1;
  time_t tGenese = mktime(&genese);
  time_t agora = time(nullptr);
  double dias = difftime(agora, tGenese) / 86400.0;
  int epoca = (int)(dias / 730.0);
  if (epoca < 0) epoca = 0;
  long recompensa = 50;
  for (int i = 0; i < epoca && recompensa > 0; i++) recompensa /= 2;
  return recompensa;
}

// Cifra simples (XOR com a chave, saída em hexadecimal)
string criptografar(string texto, string chave) {
  const char* hex = "0123456789abcdef";
  string saida;
  for (int i = 0; i < (int)texto.size(); i++) {
    unsigned char x = texto[i] ^ chave[i % chave.size()];
    saida += hex[x >> 4];
    saida += hex[x & 15];
  }
  return saida;
}

string descriptografar(string hexTexto, string chave) {
  auto valorHex = [](char c) {
    if (c >= '0' && c <= '9') return c - '0';
    return c - 'a' + 10;
  };
  string saida;
  for (int i = 0; i + 1 < (int)hexTexto.size(); i += 2) {
    unsigned char x = valorHex(hexTexto[i]) * 16 + valorHex(hexTexto[i + 1]);
    saida += (char)(x ^ chave[(i / 2) % chave.size()]);
  }
  return saida;
}

// Salva a carteira criptografada com a senha
void salvarCarteira(Carteira c, string senha) {
  string texto = c.dono + " " + c.endereco + " " + to_string(c.saldo);
  ofstream out("carteira.txt");
  out << criptografar(texto, chaveDaSenha(senha)) << endl;
}

// Abre a carteira com a senha. Devolve false se a senha estiver errada.
bool carregarCarteira(Carteira &c, string senha) {
  ifstream in("carteira.txt");
  string cifrado;
  if (!(in >> cifrado)) return false;
  string texto = descriptografar(cifrado, chaveDaSenha(senha));
  istringstream ss(texto);
  if (!(ss >> c.dono >> c.endereco >> c.saldo)) return false;
  return true;
}

bool temCarteira() {
  ifstream teste("carteira.txt");
  return (bool)teste;
}

// Pede a senha e abre a carteira que já existe
bool abrirCarteiraExistente(Carteira &c, string &senha) {
  cout << "Digite a senha da carteira: ";
  if (!(cin >> senha)) senha = "";
  if (!carregarCarteira(c, senha)) {
    cout << "Senha errada. Nao foi possivel abrir a carteira." << endl;
    return false;
  }
  return true;
}

// Cria uma carteira nova com nome e senha
void criarCarteira(Carteira &c, string &senha) {
  cout << "Qual o nome do minerador? ";
  string dono;
  if (!(cin >> dono)) dono = "Junior";
  cout << "Crie uma senha para a carteira: ";
  if (!(cin >> senha)) senha = "fichacoin";
  c.dono = dono;
  c.endereco = "FCH-" + calcularHash(0, dono, pegarHora(), "0");
  c.saldo = 0;
  salvarCarteira(c, senha);
  cout << "Carteira criada: " << c.endereco
       << " | Dono: " << c.dono << " | Saldo: 0 FCH" << endl;
}

// Um hash SHA-256 tem 64 caracteres hexadecimais
bool ehHashSHA256(string h) {
  if (h.size() != 64) return false;
  for (char c : h)
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  return true;
}

int main() {
  vector<Ficha> corrente;
  const int LIMITE = 21000000;

  cout << "FichaCoin (FCH) — A Tese das Fichas" << endl;
  cout << "O que você quer fazer?" << endl;
  cout << "1 - Minerar" << endl;
  cout << "2 - Transferir FCH" << endl;
  cout << "3 - Ver saldo da carteira" << endl;
  int opcao;
  if (!(cin >> opcao)) opcao = 1;

  // Carrega a corrente salva, se já existir
  ifstream entrada("fichacoin.txt");
  if (entrada) {
    Ficha f;
    while (entrada >> f.id >> f.dados >> f.hora >> f.hash >> f.hashAnterior) {
      corrente.push_back(f);
    }
    cout << "Corrente carregada: " << corrente.size() << " fichas." << endl;
    // Corrente antiga, com o hash simples, não vale mais
    for (int i = 0; i < (int)corrente.size(); i++) {
      if (!ehHashSHA256(corrente[i].hash) ||
          (i > 0 && !ehHashSHA256(corrente[i].hashAnterior))) {
        cout << "Corrente antiga encontrada (hash antigo, sem SHA-256)." << endl;
        cout << "Apague fichacoin.txt e carteira.txt para recomeçar." << endl;
        return 1;
      }
    }
  }

  // Ver saldo da carteira
  if (opcao == 3) {
    if (!temCarteira()) {
      cout << "Você ainda não tem carteira. Minere primeiro para criar uma." << endl;
      return 0;
    }
    Carteira carteira;
    string senha;
    if (!abrirCarteiraExistente(carteira, senha)) return 1;
    cout << "Carteira: " << carteira.endereco
         << " | Dono: " << carteira.dono
         << " | Saldo: " << carteira.saldo << " FCH" << endl;
    return 0;
  }

  // Transferir FCH para outra carteira
  if (opcao == 2) {
    if (!temCarteira()) {
      cout << "Você ainda não tem carteira. Minere primeiro para criar uma." << endl;
      return 0;
    }
    Carteira carteira;
    string senha;
    if (!abrirCarteiraExistente(carteira, senha)) return 1;
    cout << "Carteira aberta: " << carteira.endereco
         << " | Saldo: " << carteira.saldo << " FCH" << endl;
    cout << "Endereço de destino (FCH-...): ";
    string destino;
    if (!(cin >> destino)) destino = "";
    cout << "Quantos FCH? ";
    long valor;
    if (!(cin >> valor)) valor = 0;
    if (valor <= 0) {
      cout << "Valor inválido." << endl;
      return 0;
    }
    if (valor > carteira.saldo) {
      cout << "Saldo insuficiente. Você tem " << carteira.saldo << " FCH." << endl;
      return 0;
    }
    if (destino == carteira.endereco) {
      cout << "Não dá pra transferir pra você mesmo." << endl;
      return 0;
    }
    if (destino.rfind("FCH-", 0) != 0) {
      cout << "Endereço inválido. Tem que começar com FCH-." << endl;
      return 0;
    }

    // A transferência vira uma ficha na corrente, ligada por hash
    Ficha t;
    t.id = corrente.size() + 1;
    t.dados = "Transf:" + to_string(valor) + ":para:" + destino;
    t.hora = pegarHora();
    t.hashAnterior = corrente.empty() ? "0" : corrente.back().hash;
    t.hash = calcularHash(t.id, t.dados, t.hora, t.hashAnterior);
    corrente.push_back(t);
    ofstream saidaTransf("fichacoin.txt", ios::app);
    saidaTransf << t.id << " " << t.dados << " " << t.hora << " "
                << t.hash << " " << t.hashAnterior << endl;

    carteira.saldo -= valor;
    salvarCarteira(carteira, senha);
    cout << "Transferência feita! " << valor << " FCH para " << destino << endl;
    cout << "Ficha " << t.id << " registrada na corrente, hash " << t.hash << endl;
    cout << "Novo saldo: " << carteira.saldo << " FCH" << endl;
    return 0;
  }

  // Minerar: roda sem parar, uma ficha por vez até o limite
  cout << "FichaCoin (FCH) — minerando fichas sem parar..." << endl;
  cout << "Recompensa atual: " << recompensaAtual()
       << " FCH por ficha (cai pela metade a cada 2 anos)." << endl;

  Carteira carteira;
  string senha;
  if (temCarteira()) {
    if (!abrirCarteiraExistente(carteira, senha)) return 1;
    cout << "Carteira carregada: " << carteira.endereco
         << " | Dono: " << carteira.dono
         << " | Saldo: " << carteira.saldo << " FCH" << endl;
  } else {
    criarCarteira(carteira, senha);
  }

  ofstream saida("fichacoin.txt", ios::app);

  while (corrente.size() < LIMITE) {
    Ficha f;
    f.id = corrente.size() + 1;
    f.dados = "Ficha" + to_string(f.id);
    f.hora = pegarHora();
    f.hashAnterior = corrente.empty() ? "0" : corrente.back().hash;
    f.hash = calcularHash(f.id, f.dados, f.hora, f.hashAnterior);
    corrente.push_back(f);

    // Salva na hora, para não perder se fechar
    saida << f.id << " " << f.dados << " " << f.hora << " "
          << f.hash << " " << f.hashAnterior << endl;
    saida.flush();

    // Cada ficha minerada paga a recompensa atual e cai na carteira
    long recompensa = recompensaAtual();
    carteira.saldo += recompensa;
    salvarCarteira(carteira, senha);

    cout << "Criada ficha " << f.id << " as " << f.hora
         << " hash " << f.hash
         << " | +" << recompensa << " FCH"
         << " | Carteira: " << carteira.saldo << " FCH" << endl;

    this_thread::sleep_for(chrono::seconds(1)); // 1 ficha por segundo
  }

  // Valida a corrente no fim: se alguém mudou algo, o hash não bate
  bool valida = true;
  for (int i = 0; i < (int)corrente.size(); i++) {
    string esperado = calcularHash(corrente[i].id, corrente[i].dados,
                                   corrente[i].hora, corrente[i].hashAnterior);
    if (esperado != corrente[i].hash) valida = false;
    if (i > 0 && corrente[i].hashAnterior != corrente[i-1].hash)
      valida = false;
  }

  cout << (valida ? "Corrente valida!" : "Corrente quebrada!") << endl;
  cout << "Total: " << corrente.size()
       << " de no maximo " << LIMITE << endl;
  return 0;
}
