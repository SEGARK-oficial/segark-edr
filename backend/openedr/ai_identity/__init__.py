"""Identidade e SaaS dos agentes de IA (governança de IA, fase 3B; contrato ``docs/features/identidade-agentes-ia.md``).

* ``base``: a declaração comum de cada conector (escopo nativo, responsáveis, identidade de execução, uso, paginação,
  cursor, limites, exclusões, privilégio mínimo, falhas, atraso máximo) e o lote normalizado que ele devolve;
* ``http``: o cliente HTTP somente leitura, com repetição respeitando 429 e ``Retry-After``, sem logar segredo;
* ``sealed``: a credencial por tenant, cifrada no envelope da plataforma;
* ``entra`` e ``copilot_studio``: os dois primeiros conectores; ``simulated``: o provedor fictício da demo e dos
  testes, servido no nível HTTP (o código dos conectores é o mesmo);
* ``sync``: a sincronização incremental e idempotente; ``health``: a saúde do conector;
* ``evaluate``: autoridade efetiva, estados de governança e risco, puro; ``views``: as telas da console.

Somente leitura. A ação de resposta (fase 3C) tem interface definida no contrato e credencial separada, desligada.
"""
