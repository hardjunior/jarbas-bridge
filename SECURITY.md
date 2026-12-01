# Segurança

## Modelo

- O `bridge-client` abre uma ligação de saída para o `bridge-server` e autentica-se com uma `KEY`.
- Do lado do servidor, a `KEY` dá acesso a shell, ficheiros, SSH/WinRM embutidos, túnel TCP e ecrã dos
  dispositivos ligados. É a única credencial: tratá-la como palavra-passe de administrador.
- Não há porta de entrada na máquina gerida; só saída (443/80 ou o endpoint que configurares).

## Regras mínimas

1. Nunca commitar `config.txt`, `server-config.txt`, chaves ou URLs de provisionamento que devolvam a
   chave.
2. Preferir rede privada (WireGuard/Tailscale) ou túnel nomeado com autenticação; evitar expor o
   servidor diretamente à Internet.
3. Rodar a `KEY` se houver suspeita de fuga — e ter em conta que os clientes já instalados guardam a
   antiga e precisam de ser reconfigurados.
4. O endpoint de provisionamento (se usado) é tão sensível como a chave: quem o alcançar obtém a chave.

## Reportar

Falha de segurança neste projeto: abrir uma issue privada (Security → Report a vulnerability) em vez de
uma issue pública.
