// FichaCoin (FCH) — A Tese das Fichas — Junior
// Uma ficha por vez, com hora, ligada por hash na anterior.
// Limite: 21.000.000 de fichas. Roda sem parar até o limite.
// Melhor versão: salva cada ficha em fichacoin.txt, para a
// corrente não se perder quando o programa fechar.
// Carteira: cada ficha minerada vale 1 FCH e cai na carteira
// do minerador, salva em carteira.txt.
// Criptografia: a carteira é guardada criptografada com uma
// senha. Só quem sabe a senha abre a carteira. É uma cifra
// simples, de demonstração, no mesmo espírito da tese.
// Transferência: dá pra mandar FCH de uma carteira pra outra.
// A transferência vira uma ficha na corrente, ligada por hash.
#include <iostream>
#include <string>
#include <vector>
#include <ctime>
#include <thread>
#include <chrono>
#include <fstream>
#include <sstream>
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
  string endereco; // endereço da carteira, ex: FCH-123456789
  long saldo;      // saldo em FCH
};

string pegarHora() {
  time_t agora = time(nullptr);
  char buf[9];
  strftime(buf, sizeof(buf), "%H:%M:%S", localtime(&agora));
  return string(buf);
}

string calcularHash(int id, string dados, string hora, string hashAnterior) {
  string tudo = to_string(id) + dados + hora + hashAnterior;
  unsigned long h = 5381;
  for (char c : tudo) h = h * 33 + c;
  return to_string(h);
}

// Chave da senha: o hash da senha vira a chave da cifra
string chaveDaSenha(string senha) {
  return calcularHash(0, senha, "carteira", "0");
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

    // Cada ficha minerada vale 1 FCH e cai na carteira
    carteira.saldo += 1;
    salvarCarteira(carteira, senha);

    cout << "Criada ficha " << f.id << " as " << f.hora
         << " hash " << f.hash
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
