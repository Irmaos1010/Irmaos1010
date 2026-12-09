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
// Corrente fechada: só a carteira do dono, quem minerou a
// primeira ficha, pode minerar nesta corrente. Outra
// carteira tentando minerar é recusada.
// Assinaturas digitais baseadas em hash (Winternitz/WOTS),
// usando só o SHA-512, resistentes a computador quântico
// na mesma família do SHRINCS. Cada assinatura usa uma
// chave de uso único derivada da semente secreta guardada
// na carteira e revela a próxima chave pública. Toda
// transferência é assinada, e na mineração uma ficha de
// conferência a cada 100 fichas (checkpoint) é assinada,
// ancorando todas as anteriores. A conferência ao abrir
// verifica também as assinaturas.
// Rede: um nó pode servir a corrente (opção 4) e outro pode
// sincronizar com ele (opção 5), recebendo só as fichas que
// faltam e conferindo tudo — hashes, ligações, dono e
// assinaturas — antes de gravar. Corrente divergente ou
// ficha adulterada é recusada. Um computador conferindo o
// outro, como na tese. Os nós guardam os endereços que
// conhecem em nos.txt e trocam esses endereços entre si;
// com nós-semente no código, igual aos seeds do Bitcoin, o
// programa encontra a rede sozinho. Ficha nova minerada ou
// de transferência é anunciada na hora pros nós conhecidos
// (propagação ao vivo), e quem recebe confere e repassa.
// Hash: SHA-512 duplo (FIPS 180-4), com margem extra
// contra força bruta quântica.
// Segurança: ao abrir, o programa confere a corrente
// inteira (o hash de cada ficha e a ligação com a
// anterior) e recusa rodar se algo foi adulterado.
// A carteira tem um código de verificação: se mexerem
// no arquivo dela, ela não abre.
// Atenção: correntes antigas, com SHA-256, não valem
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
#include <random>
// Rede: Winsock no Windows, sockets POSIX em Linux e Mac
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
#endif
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
  string semente;  // segredo de assinatura (hex), fica só na carteira
};

string pegarHora() {
  time_t agora = time(nullptr);
  char buf[9];
  strftime(buf, sizeof(buf), "%H:%M:%S", localtime(&agora));
  return string(buf);
}

static inline uint64_t rotr64(uint64_t x, int n) {
  return (x >> n) | (x << (64 - n));
}

// SHA-512 (FIPS 180-4). Devolve os 64 bytes do resumo.
string sha512Bytes(const string& entrada) {
  static const uint64_t K[80] = {
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
  };
  uint64_t h[8] = {
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
  };

  string msg = entrada;
  uint64_t bits = (uint64_t)entrada.size() * 8;
  msg += (char)0x80;
  while (msg.size() % 128 != 112) msg += (char)0;
  for (int i = 0; i < 8; i++) msg += (char)0; // parte alta do tamanho (128 bits)
  for (int i = 7; i >= 0; i--) msg += (char)((bits >> (i * 8)) & 0xff);

  for (size_t off = 0; off < msg.size(); off += 128) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
      w[i] = 0;
      for (int j = 0; j < 8; j++)
        w[i] = (w[i] << 8) | (uint64_t)(unsigned char)msg[off + i * 8 + j];
    }
    for (int i = 16; i < 80; i++) {
      uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
      uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint64_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 80; i++) {
      uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
      uint64_t ch = (e & f) ^ (~e & g);
      uint64_t temp1 = hh + S1 + ch + K[i] + w[i];
      uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
      uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint64_t temp2 = S0 + maj;
      hh = g; g = f; f = e; e = d + temp1; d = c; c = b; b = a; a = temp1 + temp2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }

  string saida;
  for (int i = 0; i < 8; i++)
    for (int j = 56; j >= 0; j -= 8)
      saida += (char)((h[i] >> j) & 0xff);
  return saida;
}

// SHA-512 em hexadecimal (128 caracteres)
string sha512Hex(const string& entrada) {
  string raw = sha512Bytes(entrada);
  const char* hex = "0123456789abcdef";
  string saida;
  for (unsigned char c : raw) {
    saida += hex[c >> 4];
    saida += hex[c & 15];
  }
  return saida;
}

// Hash da ficha: SHA-512 duplo, pós-quântico
string calcularHash(int id, string dados, string hora, string hashAnterior) {
  string tudo = to_string(id) + dados + hora + hashAnterior;
  return sha512Hex(sha512Bytes(tudo));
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

// Bytes para hexadecimal e de volta
string paraHex(const string& bytes) {
  const char* hex = "0123456789abcdef";
  string saida;
  for (unsigned char c : bytes) {
    saida += hex[c >> 4];
    saida += hex[c & 15];
  }
  return saida;
}

string deHex(const string& hexTexto) {
  if (hexTexto.size() % 2 != 0) return "";
  string saida;
  for (int i = 0; i + 1 < (int)hexTexto.size(); i += 2) {
    auto valor = [](char c) {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      return -1;
    };
    int alto = valor(hexTexto[i]);
    int baixo = valor(hexTexto[i + 1]);
    if (alto < 0 || baixo < 0) return "";
    saida += (char)(alto * 16 + baixo);
  }
  return saida;
}

// Hash de 32 bytes para as cadeias da assinatura
string hash32(const string& entrada) {
  return sha512Bytes(entrada).substr(0, 32);
}

// Semente secreta de assinatura: 32 bytes aleatórios
string gerarSemente() {
  random_device rd;
  string bytes;
  for (int i = 0; i < 32; i++) bytes += (char)(rd() & 0xff);
  return paraHex(bytes);
}

// Assinatura Winternitz (WOTS): 67 cadeias de hash — 64 do
// resumo da ficha (32 bytes, um valor 0-15 por metade de
// byte) e 3 da soma de conferência. Cada chave assina uma
// única vez; a próxima chave pública vai revelada na ficha.
const int CADEIAS_WOTS = 67;
#ifndef INTERVALO_CHECKPOINT
#define INTERVALO_CHECKPOINT 100
#endif

vector<string> chavesSecretasWOTS(string sementeHex, long contador) {
  string semente = deHex(sementeHex);
  vector<string> sk;
  for (int i = 0; i < CADEIAS_WOTS; i++)
    sk.push_back(hash32(semente + ":" + to_string(contador) + ":" +
                        to_string(i)));
  return sk;
}

string avancarCadeia(string valor, int passos) {
  for (int i = 0; i < passos; i++) valor = hash32(valor);
  return valor;
}

// Os 67 valores (0-15) que a assinatura cobre
vector<int> valoresAssinados(string conteudo) {
  string resumo = hash32(conteudo);
  vector<int> v;
  int soma = 0;
  for (int i = 0; i < 32; i++) {
    int alto = (unsigned char)resumo[i] >> 4;
    int baixo = (unsigned char)resumo[i] & 15;
    v.push_back(alto);
    v.push_back(baixo);
    soma += (15 - alto) + (15 - baixo);
  }
  v.push_back((soma >> 8) & 15);
  v.push_back((soma >> 4) & 15);
  v.push_back(soma & 15);
  return v;
}

string chavePublicaWOTS(string sementeHex, long contador) {
  vector<string> sk = chavesSecretasWOTS(sementeHex, contador);
  string pub;
  for (int i = 0; i < CADEIAS_WOTS; i++) pub += avancarCadeia(sk[i], 15);
  return paraHex(pub);
}

string assinarWOTS(string sementeHex, long contador, string conteudo) {
  vector<string> sk = chavesSecretasWOTS(sementeHex, contador);
  vector<int> v = valoresAssinados(conteudo);
  string sig;
  for (int i = 0; i < CADEIAS_WOTS; i++) sig += avancarCadeia(sk[i], v[i]);
  return paraHex(sig);
}

bool verificarWOTS(string chavePublicaHex, string assinaturaHex,
                   string conteudo) {
  string pub = deHex(chavePublicaHex);
  string sig = deHex(assinaturaHex);
  if ((int)pub.size() != CADEIAS_WOTS * 32) return false;
  if ((int)sig.size() != CADEIAS_WOTS * 32) return false;
  vector<int> v = valoresAssinados(conteudo);
  for (int i = 0; i < CADEIAS_WOTS; i++) {
    string calc = avancarCadeia(sig.substr(i * 32, 32), 15 - v[i]);
    if (calc != pub.substr(i * 32, 32)) return false;
  }
  return true;
}

// Lê um campo ":marcador:valor" dos dados da ficha
string extrairCampo(string dados, string marcador) {
  size_t pos = dados.find(marcador);
  if (pos == string::npos) return "";
  size_t inicio = pos + marcador.size();
  size_t fim = dados.find(':', inicio);
  return dados.substr(inicio,
                      fim == string::npos ? string::npos : fim - inicio);
}

// Um hash SHA-512 tem 128 caracteres hexadecimais
bool ehHashSHA512(string h) {
  if (h.size() != 128) return false;
  for (char c : h)
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  return true;
}

// Endereço válido: FCH- seguido do hash de 128 caracteres
bool enderecoValido(string e) {
  return e.size() == 132 && e.rfind("FCH-", 0) == 0 &&
         ehHashSHA512(e.substr(4));
}

// Código de verificação da carteira: amarra dono, endereço,
// saldo, semente de assinatura e senha. Se mexerem no
// arquivo, o código não bate. Carteira antiga, sem semente,
// confere com a semente vazia, igual à fórmula anterior.
string codigoVerificacao(Carteira c, string senha) {
  return calcularHash(0, c.dono + c.endereco + to_string(c.saldo) +
                             c.semente,
                      "integridade", senha);
}

// Salva a carteira criptografada com a senha, com o código
// de verificação e a semente de assinatura junto
void salvarCarteira(Carteira c, string senha) {
  string texto = c.dono + " " + c.endereco + " " + to_string(c.saldo) +
                 " " + codigoVerificacao(c, senha) + " " + c.semente;
  ofstream out("carteira.txt");
  out << criptografar(texto, chaveDaSenha(senha)) << endl;
}

// Abre a carteira com a senha. Devolve false se a senha estiver
// errada ou se o arquivo tiver sido adulterado. Carteira
// antiga ganha código de verificação e semente de assinatura
// na primeira abertura, sem perder o saldo.
bool carregarCarteira(Carteira &c, string senha) {
  ifstream in("carteira.txt");
  string cifrado;
  if (!(in >> cifrado)) return false;
  string texto = descriptografar(cifrado, chaveDaSenha(senha));
  istringstream ss(texto);
  string verificacao;
  c.semente = "";
  if (!(ss >> c.dono >> c.endereco >> c.saldo)) return false;
  if (!enderecoValido(c.endereco)) return false;
  if (ss >> verificacao) {
    ss >> c.semente; // pode não existir em carteira antiga
    if (!c.semente.empty() &&
        (c.semente.size() != 64 || deHex(c.semente).size() != 32))
      return false;
    if (verificacao != codigoVerificacao(c, senha)) return false;
    if (c.semente.empty()) {
      c.semente = gerarSemente();
      salvarCarteira(c, senha);
      cout << "Carteira atualizada com chave de assinatura." << endl;
    }
  } else {
    c.semente = gerarSemente();
    salvarCarteira(c, senha);
    cout << "Carteira antiga atualizada com código de verificação "
            "e chave de assinatura." << endl;
  }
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
    cout << "Senha errada ou carteira adulterada. "
            "Nao foi possivel abrir a carteira." << endl;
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
  c.semente = gerarSemente();
  salvarCarteira(c, senha);
  cout << "Carteira criada: " << c.endereco
       << " | Dono: " << c.dono << " | Saldo: 0 FCH" << endl;
}

// Dono da corrente: o endereço de quem minerou a primeira
// ficha. Vazio se a corrente ainda não tem dono (corrente
// nova ou antiga, de antes da trava do dono).
string donoDaCorrente(vector<Ficha> &corrente) {
  for (int i = 0; i < (int)corrente.size(); i++) {
    string minerador = extrairCampo(corrente[i].dados, ":minerador:");
    if (!minerador.empty()) return minerador;
  }
  return "";
}

// Quantas assinaturas a corrente já tem. É o contador da
// próxima chave de uso único: contar da corrente evita
// reusar uma chave se a carteira for restaurada de cópia.
long contarAssinaturas(vector<Ficha> &corrente) {
  long n = 0;
  for (int i = 0; i < (int)corrente.size(); i++)
    if (corrente[i].dados.find(":assinatura:") != string::npos) n++;
  return n;
}

// Assina a ficha com a próxima chave de uso único da carteira.
// A primeira assinatura da corrente registra a chave pública
// do dono; toda assinatura revela a próxima chave pública.
void assinarFicha(Ficha &f, Carteira &carteira, vector<Ficha> &corrente) {
  long contador = contarAssinaturas(corrente);
  string conteudo = to_string(f.id) + f.dados + f.hora + f.hashAnterior;
  string assinatura = assinarWOTS(carteira.semente, contador, conteudo);
  string proxima = chavePublicaWOTS(carteira.semente, contador + 1);
  if (contador == 0)
    f.dados += ":chave:" + chavePublicaWOTS(carteira.semente, 0);
  f.dados += ":assinatura:" + assinatura + ":proximaChave:" + proxima;
}

// Confere a corrente inteira: id em ordem, cada ficha ligada
// na anterior, o hash recalculado batendo com o guardado,
// todas as fichas mineradas pelo dono da corrente e cada
// assinatura válida na cadeia de chaves do dono.
// Se algo foi adulterado, devolve false e diz qual ficha quebrou.
bool validarCorrente(vector<Ficha> &corrente, int &fichaQuebrada) {
  string dono = "";
  string chaveAtual = "";
  for (int i = 0; i < (int)corrente.size(); i++) {
    string anteriorEsperado = (i == 0) ? "0" : corrente[i - 1].hash;
    string hashEsperado = calcularHash(corrente[i].id, corrente[i].dados,
                                       corrente[i].hora,
                                       corrente[i].hashAnterior);
    if (corrente[i].id != i + 1 ||
        corrente[i].hashAnterior != anteriorEsperado ||
        hashEsperado != corrente[i].hash) {
      fichaQuebrada = corrente[i].id;
      return false;
    }
    // Corrente fechada: só o dono minera. Ficha minerada por
    // outro endereço quebra a corrente.
    string minerador = extrairCampo(corrente[i].dados, ":minerador:");
    if (!minerador.empty()) {
      if (dono.empty()) dono = minerador;
      else if (minerador != dono) {
        fichaQuebrada = corrente[i].id;
        return false;
      }
    }
    // Assinatura: a primeira registra a chave pública do dono;
    // cada uma confere na chave atual e revela a próxima.
    string assinatura = extrairCampo(corrente[i].dados, ":assinatura:");
    if (!assinatura.empty()) {
      string chave = extrairCampo(corrente[i].dados, ":chave:");
      if (chaveAtual.empty()) {
        if (chave.empty()) {
          fichaQuebrada = corrente[i].id;
          return false;
        }
        chaveAtual = chave;
      }
      size_t corte = corrente[i].dados.find(":chave:");
      size_t corte2 = corrente[i].dados.find(":assinatura:");
      if (corte == string::npos || corte2 < corte) corte = corte2;
      string dadosBase = corrente[i].dados.substr(0, corte);
      string conteudo = to_string(corrente[i].id) + dadosBase +
                        corrente[i].hora + corrente[i].hashAnterior;
      if (!verificarWOTS(chaveAtual, assinatura, conteudo)) {
        fichaQuebrada = corrente[i].id;
        return false;
      }
      string proxima = extrairCampo(corrente[i].dados, ":proximaChave:");
      if (proxima.empty()) {
        fichaQuebrada = corrente[i].id;
        return false;
      }
      chaveAtual = proxima;
    }
  }
  return true;
}

// Carrega a corrente salva em fichacoin.txt
vector<Ficha> carregarCorrente() {
  vector<Ficha> corrente;
  ifstream entrada("fichacoin.txt");
  Ficha f;
  while (entrada >> f.id >> f.dados >> f.hora >> f.hash >> f.hashAnterior)
    corrente.push_back(f);
  return corrente;
}

// ----- Rede entre computadores -----

const int PORTA_PADRAO = 21021;

// Tipo do socket e diferenças entre Windows e POSIX
#ifdef _WIN32
using Socket = SOCKET;
const Socket SOCKET_INVALIDO = INVALID_SOCKET;
using TamanhoEndereco = int;
void fecharSocket(Socket s) { closesocket(s); }
bool iniciarRede() {
  WSADATA dados;
  return WSAStartup(MAKEWORD(2, 2), &dados) == 0;
}
#else
using Socket = int;
const Socket SOCKET_INVALIDO = -1;
using TamanhoEndereco = socklen_t;
void fecharSocket(Socket s) { close(s); }
bool iniciarRede() { return true; }
#endif

bool enviarTudo(Socket sock, string texto) {
  size_t enviado = 0;
  while (enviado < texto.size()) {
    int n = send(sock, texto.data() + enviado,
                 (int)(texto.size() - enviado), 0);
    if (n <= 0) return false;
    enviado += n;
  }
  return true;
}

// Lê uma linha (até o \n) do socket, guardando o resto no buffer
bool lerLinha(Socket sock, string &buffer, string &linha) {
  while (true) {
    size_t pos = buffer.find('\n');
    if (pos != string::npos) {
      linha = buffer.substr(0, pos);
      buffer.erase(0, pos + 1);
      return true;
    }
    char tmp[8192];
    int n = recv(sock, tmp, sizeof(tmp), 0);
    if (n <= 0) return false;
    buffer.append(tmp, n);
  }
}

// Nós-semente: endereços de nós públicos conhecidos, dentro
// do programa, igual aos seeds do Bitcoin. Quando houver um
// nó público da FichaCoin, o endereço dele entra aqui e todo
// programa novo encontra a rede sozinho.
vector<string> NOS_SEMENTE = {
    // "203.0.113.10:21021",
};

// Nós conhecidos ficam guardados em nos.txt, um "ip:porta"
// por linha, e os nós trocam esses endereços entre si.
vector<string> carregarNos() {
  vector<string> nos;
  ifstream entrada("nos.txt");
  string linha;
  while (entrada >> linha) nos.push_back(linha);
  return nos;
}

void guardarNo(string endereco) {
  vector<string> nos = carregarNos();
  for (int i = 0; i < (int)nos.size(); i++)
    if (nos[i] == endereco) return;
  ofstream out("nos.txt", ios::app);
  out << endereco << endl;
}

// Conecta com prazo: nó fora do ar não trava o programa
Socket conectarComPrazo(string ip, int porta, int segundos) {
  Socket sock = socket(AF_INET, SOCK_STREAM, 0);
  if (sock == SOCKET_INVALIDO) return SOCKET_INVALIDO;
  sockaddr_in endereco{};
  endereco.sin_family = AF_INET;
  endereco.sin_port = htons(porta);
  if (inet_pton(AF_INET, ip.c_str(), &endereco.sin_addr) != 1) {
    fecharSocket(sock);
    return SOCKET_INVALIDO;
  }
#ifdef _WIN32
  u_long naoBloqueia = 1;
  ioctlsocket(sock, FIONBIO, &naoBloqueia);
#else
  int flags = fcntl(sock, F_GETFL, 0);
  fcntl(sock, F_SETFL, flags | O_NONBLOCK);
#endif
  int r = connect(sock, (sockaddr *)&endereco, sizeof(endereco));
#ifdef _WIN32
  bool emAndamento = (r < 0 && WSAGetLastError() == WSAEWOULDBLOCK);
#else
  bool emAndamento = (r < 0 && errno == EINPROGRESS);
#endif
  if (emAndamento) {
    fd_set escrita;
    FD_ZERO(&escrita);
    FD_SET(sock, &escrita);
    timeval prazo{segundos, 0};
    if (select((int)sock + 1, nullptr, &escrita, nullptr, &prazo) <= 0) {
      fecharSocket(sock);
      return SOCKET_INVALIDO;
    }
    int erro = 0;
    TamanhoEndereco tam = sizeof(erro);
    getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&erro, &tam);
    if (erro != 0) {
      fecharSocket(sock);
      return SOCKET_INVALIDO;
    }
  } else if (r < 0) {
    fecharSocket(sock);
    return SOCKET_INVALIDO;
  }
#ifdef _WIN32
  naoBloqueia = 0;
  ioctlsocket(sock, FIONBIO, &naoBloqueia);
#else
  fcntl(sock, F_SETFL, flags);
#endif
  return sock;
}

// Propagação ao vivo: anuncia uma ficha nova para os nós
// conhecidos, na hora que ela nasce. Quem recebe confere e
// repassa pros nós dele. Devolve quantos nós aceitaram.
int anunciarFicha(Ficha f, int minhaPorta, string exceto = "") {
  vector<string> nos = carregarNos();
  int aceitas = 0;
  for (int i = 0; i < (int)nos.size(); i++) {
    if (nos[i] == exceto) continue;
    size_t pos = nos[i].rfind(':');
    if (pos == string::npos) continue;
    string ipNo = nos[i].substr(0, pos);
    int portaNo = stoi(nos[i].substr(pos + 1));
    Socket sock = conectarComPrazo(ipNo, portaNo, 1);
    if (sock == SOCKET_INVALIDO) continue;
    enviarTudo(sock, "FICHA_NOVA " + to_string(minhaPorta) + " " +
                         to_string(f.id) + " " + f.dados + " " + f.hora +
                         " " + f.hash + " " + f.hashAnterior + "\n");
    string buffer, resposta;
    if (lerLinha(sock, buffer, resposta) && resposta == "OK") aceitas++;
    fecharSocket(sock);
  }
  return aceitas;
}

// Opção 4: fica escutando e serve a corrente para outros nós.
// Cada nó pede SINCRONIZAR <altura> <hash da ponta> <porta
// dele> e recebe só as fichas que faltam. Se a ponta dele não
// bate com a nossa na mesma altura, as correntes divergiram:
// recusa. Com o comando NOS, o nó recebe os endereços que
// conhecemos — é assim que a rede se apresenta.
void servirRede() {
  string entrada;
  cout << "Porta para escutar [" << PORTA_PADRAO << "]: ";
  getline(cin, entrada);
  int porta = entrada.empty() ? PORTA_PADRAO : stoi(entrada);
  Socket servidor = socket(AF_INET, SOCK_STREAM, 0);
  int sim = 1;
  setsockopt(servidor, SOL_SOCKET, SO_REUSEADDR, (char *)&sim,
             sizeof(sim));
  sockaddr_in endereco{};
  endereco.sin_family = AF_INET;
  endereco.sin_addr.s_addr = INADDR_ANY;
  endereco.sin_port = htons(porta);
  if (bind(servidor, (sockaddr *)&endereco, sizeof(endereco)) < 0 ||
      listen(servidor, 5) < 0) {
    cout << "Não consegui escutar na porta " << porta << "." << endl;
    return;
  }
  cout << "Servindo a rede na porta " << porta
       << ". Outro computador pode sincronizar com este nó." << endl;
  while (true) {
    sockaddr_in clienteEndereco{};
    TamanhoEndereco tamCliente = sizeof(clienteEndereco);
    Socket cliente = accept(servidor, (sockaddr *)&clienteEndereco,
                            &tamCliente);
    if (cliente == SOCKET_INVALIDO) continue;
    char ipCliente[INET_ADDRSTRLEN] = "";
    inet_ntop(AF_INET, &clienteEndereco.sin_addr, ipCliente,
              sizeof(ipCliente));
    string buffer, linha;
    while (lerLinha(cliente, buffer, linha)) {
      istringstream ss(linha);
      string comando;
      ss >> comando;
      if (comando == "SINCRONIZAR") {
        string hashPonta;
        long altura = 0;
        int portaDele = 0;
        ss >> altura >> hashPonta >> portaDele;
        // Quem sincroniza e também serve entra na nossa lista
        if (portaDele > 0)
          guardarNo(string(ipCliente) + ":" + to_string(portaDele));
        // Relê a corrente a cada pedido: fichas mineradas por
        // outro processo entram na resposta
        vector<Ficha> corrente = carregarCorrente();
        if (altura < 0 || altura > (long)corrente.size() ||
            (altura > 0 && corrente[altura - 1].hash != hashPonta)) {
          enviarTudo(cliente, "DIVERGENCIA\n");
          cout << "Nó com corrente divergente recusado." << endl;
        } else {
          long enviadas = 0;
          for (long i = altura; i < (long)corrente.size(); i++) {
            Ficha &f = corrente[i];
            enviarTudo(cliente,
                       "FICHA " + to_string(f.id) + " " + f.dados + " " +
                           f.hora + " " + f.hash + " " + f.hashAnterior +
                           "\n");
            enviadas++;
          }
          enviarTudo(cliente, "FIM " + to_string(corrente.size()) + "\n");
          cout << "Nó sincronizou: " << enviadas << " fichas enviadas."
               << endl;
        }
      } else if (comando == "NOS") {
        vector<string> nos = carregarNos();
        for (int i = 0; i < (int)nos.size(); i++)
          enviarTudo(cliente, "NO " + nos[i] + "\n");
        enviarTudo(cliente, "FIM " + to_string(nos.size()) + "\n");
      } else if (comando == "FICHA_NOVA") {
        // Propagação ao vivo: ficha nova chegando de outro nó.
        // Só entra se for a próxima da corrente e conferir tudo.
        int portaDele = 0;
        Ficha f;
        ss >> portaDele >> f.id >> f.dados >> f.hora >> f.hash >>
            f.hashAnterior;
        if (portaDele > 0)
          guardarNo(string(ipCliente) + ":" + to_string(portaDele));
        vector<Ficha> corrente = carregarCorrente();
        if (f.id <= (int)corrente.size() &&
            corrente[f.id - 1].hash == f.hash) {
          enviarTudo(cliente, "OK\n"); // já tínhamos essa ficha
        } else if (f.id == (int)corrente.size() + 1) {
          vector<Ficha> completa = corrente;
          completa.push_back(f);
          int fichaQuebrada = 0;
          if (validarCorrente(completa, fichaQuebrada)) {
            ofstream out("fichacoin.txt", ios::app);
            out << f.id << " " << f.dados << " " << f.hora << " "
                << f.hash << " " << f.hashAnterior << endl;
            enviarTudo(cliente, "OK\n");
            cout << "Ficha " << f.id
                 << " recebida pela rede e conferida." << endl;
            // Repassa pros outros nós que conhecemos
            string remetente = portaDele > 0
                ? string(ipCliente) + ":" + to_string(portaDele)
                : "";
            anunciarFicha(f, porta, remetente);
          } else {
            enviarTudo(cliente, "RECUSADA\n");
            cout << "Ficha " << f.id
                 << " recusada: não confere." << endl;
          }
        } else {
          // Falta ficha anterior ou a corrente divergiu
          enviarTudo(cliente, "RECUSADA\n");
          cout << "Ficha " << f.id << " recusada: corrente local com "
               << corrente.size() << " fichas." << endl;
        }
      } else {
        enviarTudo(cliente, "ERRO comando desconhecido\n");
        break;
      }
    }
    fecharSocket(cliente);
  }
}

// Sincroniza com um nó: recebe as fichas que faltam, confere
// a corrente inteira com elas e só então grava. Depois pede
// os endereços que ele conhece e guarda na nossa lista.
bool sincronizarComNo(string ip, int porta, int minhaPorta) {
  Socket sock = conectarComPrazo(ip, porta, 3);
  if (sock == SOCKET_INVALIDO) return false;
  vector<Ficha> corrente = carregarCorrente();
  string hashPonta = corrente.empty() ? "0" : corrente.back().hash;
  enviarTudo(sock, "SINCRONIZAR " + to_string(corrente.size()) + " " +
                       hashPonta + " " + to_string(minhaPorta) + "\n");
  string buffer, linha;
  vector<Ficha> novas;
  bool fim = false;
  while (lerLinha(sock, buffer, linha)) {
    istringstream ss(linha);
    string comando;
    ss >> comando;
    if (comando == "FICHA") {
      Ficha f;
      ss >> f.id >> f.dados >> f.hora >> f.hash >> f.hashAnterior;
      novas.push_back(f);
    } else if (comando == "FIM") {
      fim = true;
      break;
    } else if (comando == "DIVERGENCIA") {
      cout << "As correntes divergiram: o outro nó não tem a mesma "
              "ficha na ponta. Sincronização recusada."
           << endl;
      fecharSocket(sock);
      return false;
    } else {
      break;
    }
  }
  if (!fim) {
    cout << "A conexão caiu no meio da sincronização. "
            "Nada foi gravado."
         << endl;
    fecharSocket(sock);
    return false;
  }
  if (!novas.empty()) {
    // Um computador conferindo o outro: só grava se a corrente
    // completa, com as fichas novas, passar na conferência
    vector<Ficha> completa = corrente;
    completa.insert(completa.end(), novas.begin(), novas.end());
    int fichaQuebrada = 0;
    if (!validarCorrente(completa, fichaQuebrada)) {
      cout << "Fichas recebidas não conferem (ficha " << fichaQuebrada
           << "). Nada foi gravado." << endl;
      fecharSocket(sock);
      return false;
    }
    ofstream out("fichacoin.txt", ios::app);
    for (int i = 0; i < (int)novas.size(); i++) {
      Ficha &f = novas[i];
      out << f.id << " " << f.dados << " " << f.hora << " " << f.hash
          << " " << f.hashAnterior << endl;
    }
    cout << "Sincronizado com " << ip << ":" << porta << ": "
         << novas.size()
         << " fichas novas recebidas e conferidas. Corrente com "
         << completa.size() << " fichas." << endl;
  } else {
    cout << "Já estava sincronizado com " << ip << ":" << porta << ": "
         << corrente.size() << " fichas." << endl;
  }
  guardarNo(ip + ":" + to_string(porta));
  // Troca de endereços: pede os nós que ele conhece
  enviarTudo(sock, "NOS\n");
  int aprendidos = 0;
  while (lerLinha(sock, buffer, linha)) {
    istringstream ss(linha);
    string comando, enderecoNo;
    ss >> comando >> enderecoNo;
    if (comando == "NO") {
      vector<string> antes = carregarNos();
      guardarNo(enderecoNo);
      if ((int)carregarNos().size() > (int)antes.size()) aprendidos++;
    } else {
      break;
    }
  }
  fecharSocket(sock);
  if (aprendidos > 0)
    cout << "Aprendi " << aprendidos
         << " endereço(s) de nós novos com ele." << endl;
  return true;
}

// Opção 5: sincroniza com outro computador. Com IP digitado,
// conecta nele; só com Enter, procura sozinho nos nós
// conhecidos e nos nós-semente, igual ao Bitcoin.
void sincronizarRede() {
  string ip, entrada;
  cout << "IP do outro computador [Enter = procurar na rede]: ";
  getline(cin, ip);
  cout << "Sua porta de escuta [" << PORTA_PADRAO
       << ", 0 = não sirvo]: ";
  getline(cin, entrada);
  int minhaPorta = entrada.empty() ? PORTA_PADRAO : stoi(entrada);
  if (!ip.empty()) {
    cout << "Porta dele [" << PORTA_PADRAO << "]: ";
    getline(cin, entrada);
    int porta = entrada.empty() ? PORTA_PADRAO : stoi(entrada);
    if (!sincronizarComNo(ip, porta, minhaPorta))
      cout << "Não consegui sincronizar com " << ip << ":" << porta
           << "." << endl;
    return;
  }
  vector<string> candidatos = carregarNos();
  for (int i = 0; i < (int)NOS_SEMENTE.size(); i++)
    candidatos.push_back(NOS_SEMENTE[i]);
  if (candidatos.empty()) {
    cout << "Ainda não conheço nenhum nó. Sincronize uma vez "
            "digitando o IP de um nó, ou espere um nó-semente "
            "público entrar no programa."
         << endl;
    return;
  }
  for (int i = 0; i < (int)candidatos.size(); i++) {
    size_t pos = candidatos[i].rfind(':');
    if (pos == string::npos) continue;
    string ipNo = candidatos[i].substr(0, pos);
    int portaNo = stoi(candidatos[i].substr(pos + 1));
    cout << "Tentando nó " << candidatos[i] << "..." << endl;
    if (sincronizarComNo(ipNo, portaNo, minhaPorta)) return;
  }
  cout << "Nenhum nó conhecido respondeu." << endl;
}

int main() {
#ifdef _WIN32
  // Console do Windows em UTF-8, pra acentos saírem certos
  SetConsoleOutputCP(CP_UTF8);
  SetConsoleCP(CP_UTF8);
#endif
  iniciarRede();
  vector<Ficha> corrente;
  const int LIMITE = 21000000;

  cout << "FichaCoin (FCH) — A Tese das Fichas" << endl;
  cout << "O que você quer fazer?" << endl;
  cout << "1 - Minerar" << endl;
  cout << "2 - Transferir FCH" << endl;
  cout << "3 - Ver saldo da carteira" << endl;
  cout << "4 - Servir a rede (outros nós sincronizam com este)" << endl;
  cout << "5 - Sincronizar com outro computador" << endl;
  int opcao;
  if (!(cin >> opcao)) opcao = 1;
  cin.ignore(); // consome o Enter depois do número

  // Carrega a corrente salva, se já existir
  corrente = carregarCorrente();
  if (!corrente.empty()) {
    cout << "Corrente carregada: " << corrente.size() << " fichas." << endl;
    // Corrente antiga, com SHA-256, não vale mais
    for (int i = 0; i < (int)corrente.size(); i++) {
      if (!ehHashSHA512(corrente[i].hash) ||
          (i > 0 && !ehHashSHA512(corrente[i].hashAnterior))) {
        cout << "Corrente antiga encontrada (hash antigo, sem SHA-512)." << endl;
        cout << "Apague fichacoin.txt e carteira.txt para recomeçar." << endl;
        return 1;
      }
    }
    // Confere a corrente inteira antes de usar: se alguém
    // adulterou fichacoin.txt, o programa recusa rodar
    int fichaQuebrada = 0;
    if (!validarCorrente(corrente, fichaQuebrada)) {
      cout << "Corrente quebrada na ficha " << fichaQuebrada
           << ": hash, minerador ou assinatura não confere. "
              "Alguém adulterou fichacoin.txt."
           << endl;
      cout << "O programa não vai continuar sobre uma corrente quebrada."
           << endl;
      return 1;
    }
    if (!corrente.empty())
      cout << "Corrente validada: hashes e ligações conferem." << endl;
  }

  // Rede entre computadores
  if (opcao == 4) {
    servirRede();
    return 0;
  }
  if (opcao == 5) {
    sincronizarRede();
    return 0;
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

    // A transferência vira uma ficha na corrente, ligada por
    // hash e assinada pela chave do dono da carteira
    Ficha t;
    t.id = corrente.size() + 1;
    t.dados = "Transf:" + to_string(valor) + ":para:" + destino;
    t.hora = pegarHora();
    t.hashAnterior = corrente.empty() ? "0" : corrente.back().hash;
    assinarFicha(t, carteira, corrente);
    t.hash = calcularHash(t.id, t.dados, t.hora, t.hashAnterior);
    corrente.push_back(t);
    ofstream saidaTransf("fichacoin.txt", ios::app);
    saidaTransf << t.id << " " << t.dados << " " << t.hora << " "
                << t.hash << " " << t.hashAnterior << endl;

    carteira.saldo -= valor;
    salvarCarteira(carteira, senha);
    int anunciada = anunciarFicha(t, 0);
    cout << "Transferência feita e assinada! " << valor << " FCH para "
         << destino << endl;
    if (anunciada > 0)
      cout << "Anunciada a " << anunciada << " nó(s) da rede." << endl;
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

  // Corrente fechada: só a carteira do dono minera aqui
  string dono = donoDaCorrente(corrente);
  if (!dono.empty() && carteira.endereco != dono) {
    cout << "Esta corrente é fechada: só o dono pode minerar nela."
         << endl;
    cout << "Dono da corrente: " << dono << endl;
    cout << "Sua carteira: " << carteira.endereco << endl;
    return 1;
  }
  if (dono.empty())
    cout << "Sua carteira é a dona desta corrente: "
            "só ela minera aqui." << endl;
  else
    cout << "Corrente fechada do dono: só a sua carteira minera aqui."
         << endl;

  ofstream saida("fichacoin.txt", ios::app);

  while (corrente.size() < LIMITE) {
    Ficha f;
    f.id = corrente.size() + 1;
    f.dados = "Ficha" + to_string(f.id) + ":minerador:" + carteira.endereco;
    f.hora = pegarHora();
    f.hashAnterior = corrente.empty() ? "0" : corrente.back().hash;
    // Checkpoint assinado: a primeira ficha e uma a cada
    // INTERVALO_CHECKPOINT fichas levam a assinatura do dono
    bool checkpoint = (f.id == 1 || f.id % INTERVALO_CHECKPOINT == 0);
    if (checkpoint) assinarFicha(f, carteira, corrente);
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

    // Propagação ao vivo: anuncia a ficha pros nós conhecidos
    int anunciada = anunciarFicha(f, 0);

    cout << "Criada ficha " << f.id << " as " << f.hora
         << " hash " << f.hash
         << " | +" << recompensa << " FCH"
         << " | Carteira: " << carteira.saldo << " FCH"
         << (checkpoint ? " | checkpoint assinado" : "")
         << (anunciada > 0
                 ? " | anunciada a " + to_string(anunciada) + " nó(s)"
                 : "")
         << endl;

    this_thread::sleep_for(chrono::seconds(1)); // 1 ficha por segundo
  }

  // Valida a corrente no fim: se alguém mudou algo, o hash não bate
  int fichaQuebrada = 0;
  bool valida = validarCorrente(corrente, fichaQuebrada);

  cout << (valida ? "Corrente valida!" : "Corrente quebrada!") << endl;
  cout << "Total: " << corrente.size()
       << " de no maximo " << LIMITE << endl;
  return 0;
}
