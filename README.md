# Lab de Força Bruta e Password Spraying — Metasploitable 2 / DVWA

Conjunto de scripts para um laboratório prático de testes de autenticação (brute force e password spraying) contra alvos **intencionalmente vulneráveis**, usados para fins de estudo em cibersegurança.

> ⚠️ **Aviso legal e ético**
> Este material foi desenvolvido e executado **exclusivamente em ambiente de laboratório isolado** (rede *Host-Only* do VirtualBox, sem acesso à internet ou a redes de terceiros), contra as máquinas **Metasploitable 2** e **DVWA (Damn Vulnerable Web Application)**, que são projetadas de propósito para prática de segurança ofensiva.
> **Não execute estes scripts contra sistemas, redes ou aplicações que não sejam seus ou para os quais você não tenha autorização explícita e por escrito.** Testes de invasão não autorizados são crime em praticamente todas as jurisdições (no Brasil, podem se enquadrar na Lei nº 12.737/2012 e no Marco Civil da Internet, entre outras normas). O uso aqui é estritamente educacional.

---

## Objetivo

Demonstrar, de forma prática, técnicas de:

- Reconhecimento de serviços (Nmap)
- Força bruta de credenciais em FTP, formulários web e SMB (Medusa)
- Enumeração de usuários via SMB
- Password spraying
- **Bypass de proteção anti-CSRF** em formulários web que exigem token dinâmico (DVWA nível Medium/High), algo que ferramentas "stateless" como o Medusa não conseguem fazer sozinhas

## Ambiente de teste

| Item | Detalhe |
|---|---|
| Atacante | Kali Linux |
| Alvo | Metasploitable 2 (inclui DVWA) |
| Rede | Host-Only (VirtualBox), ex.: `192.168.56.0/24` |
| Isolamento | Sem rota para internet ou rede física |

Os IPs usados nos exemplos (`192.168.56.x`) correspondem à faixa padrão do adaptador *Host-Only* do VirtualBox e devem ser substituídos pelo IP real atribuído à sua VM alvo (`ifconfig`/`ip a` dentro da Metasploitable2).

## Pré-requisitos

```bash
# No Kali (geralmente já vem instalado)
sudo apt install nmap medusa smbclient

# Para o script Python
pip install requests beautifulsoup4 --break-system-packages
```

---

## Estrutura do repositório

```
.
├── run_lab_medusa.sh          # Automação em Bash: recon + brute force (FTP/Web/SMB) + spraying
├── dvwa_bruteforce_csrf.py    # Brute force no DVWA com bypass de CSRF (Medium/High)
├── wordlists/                 # Gerado automaticamente pelo run_lab_medusa.sh
└── evidencias/                # Logs de saída de cada execução (gerado automaticamente)
```

---

## 1. `run_lab_medusa.sh`

Script Bash que automatiza todo o fluxo de reconhecimento e ataque contra a Metasploitable2, pensado para o nível **Low** de segurança do DVWA e serviços nativos da VM (FTP, SMB).

### Etapas

0. **Checagem de host ativo** — `ping` antes de iniciar, evitando falhas silenciosas se a VM estiver desligada.
1. **Reconhecimento** — `nmap -sV` nas portas 21 (FTP), 80 (HTTP), 139/445 (SMB).
2. **Força bruta FTP** — Medusa contra `vsftpd 2.3.4` usando wordlists de usuários/senhas comuns.
3. **Força bruta web (DVWA, nível Low)** — Medusa com módulo `web-form`, usando cookie de sessão fixo. Se o `PHPSESSID` não for informado, o script tenta capturá-lo automaticamente via `curl`, autenticando no DVWA com as credenciais informadas em `DVWA_USER`/`DVWA_PASS`.
4. **Enumeração SMB** — script NSE `smb-enum-users` do Nmap.
5. **Password spraying SMB** — uma única senha testada contra múltiplos usuários (evita bloqueio por tentativas excessivas no mesmo usuário).
6. **Validação de acesso** — `smbclient -L` para listar compartilhamentos com as credenciais obtidas.

Todas as saídas são salvas em `evidencias/` com timestamp, para relatório posterior.

### Uso

```bash
chmod +x run_lab_medusa.sh

# Uso básico (tenta capturar o PHPSESSID automaticamente)
./run_lab_medusa.sh <IP_DO_ALVO>

# Informando o PHPSESSID manualmente (sessão já autenticada no navegador)
./run_lab_medusa.sh <IP_DO_ALVO> <PHPSESSID>

# Customizando as credenciais usadas na captura automática do cookie
DVWA_USER=admin DVWA_PASS=password ./run_lab_medusa.sh <IP_DO_ALVO>
```

### Limitações conhecidas

- Funciona apenas no nível **Low** de segurança do DVWA. A partir do **Medium**, o formulário de brute force passa a exigir um token anti-CSRF (`user_token`) que muda a cada requisição — o Medusa, por reutilizar sempre o mesmo cookie estático, falha nesse cenário. É exatamente essa limitação que o script Python abaixo resolve.
- As wordlists embutidas são propositalmente pequenas e específicas para a Metasploitable2 — não substituem uma wordlist real de pentest (ex.: SecLists/`rockyou.txt`).

---

## 2. `dvwa_bruteforce_csrf.py`

Script em Python (`requests` + `BeautifulSoup`) que demonstra como contornar a proteção anti-CSRF do DVWA nos níveis **Medium** e **High**, extraindo dinamicamente o `user_token` antes de cada tentativa — simulando o comportamento de um navegador real.

### Como funciona

1. Autentica na tela de login do DVWA, extraindo o `user_token` da própria página de login antes de enviar as credenciais.
2. Ajusta o nível de segurança do DVWA (`/security.php`) para `low`, `medium` ou `high`.
3. Para cada combinação usuário/senha:
   - Faz um `GET` na página do módulo *Brute Force* **apenas para extrair o `user_token` atual**;
   - Envia a tentativa de login já com esse token embutido;
   - Classifica o resultado (`FALHA` / `SUCESSO` / `INDEFINIDO`) com base no conteúdo da resposta.
4. Grava um log de evidências em `evidencias/dvwa_csrf_bruteforce_<timestamp>.log`.

### Uso

```bash
python3 dvwa_bruteforce_csrf.py \
  --target <IP_DO_ALVO> \
  --dvwa-user admin --dvwa-pass password \
  --users wordlists/users.txt \
  --passwords wordlists/passwords.txt \
  --level medium
```

### Parâmetros

| Parâmetro | Obrigatório | Descrição |
|---|---|---|
| `--target` | sim | IP ou host do DVWA |
| `--dvwa-user` | não (default `admin`) | Usuário para autenticar na aplicação (não é o alvo do brute force) |
| `--dvwa-pass` | não (default `password`) | Senha correspondente |
| `--users` | sim | Arquivo com lista de usuários-alvo, um por linha |
| `--passwords` | sim | Arquivo com lista de senhas, um por linha |
| `--level` | não (default `medium`) | Nível de segurança do DVWA a configurar: `low`, `medium` ou `high` |
| `--delay` | não (default `0.3`) | Atraso em segundos entre tentativas |
| `--evidence` | não | Caminho customizado para o arquivo de log |

### Por que isso importa (contexto técnico)

- **Low**: nenhum token é exigido — qualquer ferramenta stateless (Medusa, Hydra, Burp Intruder sem macro) funciona.
- **Medium**: o formulário passa a incluir `user_token`, invalidado a cada requisição. Ferramentas que não reavaliam a resposta anterior falham nesse ponto — daí a necessidade de extrair o token via *HTML parsing* (`BeautifulSoup`) antes de cada tentativa.
- **High**: além do CSRF, o DVWA costuma adicionar verificações adicionais (ex.: `Referer`, atraso anti-timing). Este script cobre o bypass de CSRF, mas pode não contornar todas as proteções do nível High dependendo da versão do DVWA — vale validar e documentar separadamente no relatório do projeto.

### Limitações conhecidas

- O script para na primeira senha correta por usuário (`break` no loop interno). Remova esse `break` se o objetivo for mapear todas as senhas válidas por usuário.
- Não implementa tratamento de *rate limiting*/bloqueio de conta, caso o alvo venha a implementar esse tipo de defesa.

---

## Checklist de segurança antes de rodar

- [ ] Estou executando dentro de uma rede isolada (Host-Only / Lab), sem rota para a internet ou redes de terceiros.
- [ ] O alvo é uma VM de minha propriedade, criada para fins de estudo (Metasploitable2/DVWA).
- [ ] Tenho autorização por escrito, caso o alvo não seja um ambiente pessoal de laboratório.
- [ ] As credenciais e tokens usados nos exemplos deste README são fictícios/placeholders e devem ser substituídos pelos valores reais do seu ambiente.

## Referências

- [DVWA — Damn Vulnerable Web Application](https://github.com/digininja/DVWA)
- [Metasploitable2 — Rapid7](https://docs.rapid7.com/metasploit/metasploitable-2/)
- [Medusa — Parallel Network Login Auditor](https://github.com/jmk-foofus/medusa)

---

## Autor

Projeto de estudo em cibersegurança — Erick Oliveira Ferrari/ Erick\Ferrari9.
