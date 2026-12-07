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

int main() {
  vector<Ficha> corrente;
  const int LIMITE = 21000000;

  cout << "FichaCoin (FCH) — minerando fichas sem parar..." << endl;

  // Carrega a corrente salva, se já existir
  ifstream entrada("fichacoin.txt");
  if (entrada) {
    Ficha f;
    while (entrada >> f.id >> f.dados >> f.hora >> f.hash >> f.hashAnterior) {
      corrente.push_back(f);
    }
    cout << "Corrente carregada: " << corrente.size() << " fichas." << endl;
  }

  // Carteira do minerador, protegida por senha
  Carteira carteira;
  string senha;
  ifstream teste("carteira.txt");
  bool temCarteira = (bool)teste;
  teste.close();
  if (temCarteira) {
    cout << "Digite a senha da carteira: ";
    if (!(cin >> senha)) senha = "";
    if (!carregarCarteira(carteira, senha)) {
      cout << "Senha errada. Nao foi possivel abrir a carteira." << endl;
      return 1;
    }
    cout << "Carteira aberta: " << carteira.endereco
         << " | Dono: " << carteira.dono
         << " | Saldo: " << carteira.saldo << " FCH" << endl;
  } else {
    cout << "Qual o nome do minerador? ";
    string dono;
    if (!(cin >> dono)) dono = "Junior";
    cout << "Crie uma senha para a carteira: ";
    if (!(cin >> senha)) senha = "fichacoin";
    carteira.dono = dono;
    carteira.endereco = "FCH-" + calcularHash(0, dono, pegarHora(), "0");
    carteira.saldo = 0;
    salvarCarteira(carteira, senha);
    cout << "Carteira criada: " << carteira.endereco
         << " | Dono: " << carteira.dono << " | Saldo: 0 FCH" << endl;
  }

  ofstream saida("fichacoin.txt", ios::app);

  // Roda sem parar: uma ficha por vez até o limite de 21 milhões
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
