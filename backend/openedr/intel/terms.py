"""The versioned terms the tenant administrator accepts before anything is shared (contract K7).

A new version is a new entry here (never an edit of a published one): a tenant that accepted an older
version keeps sharing under it, and the console asks for the new acceptance (``terms_outdated``). The text
states facts about what this software does; the legal review of the wording (and of the data processing
addendum that goes with the contract) is the owner's, before production (docs/features/intel-sharing.md).
"""

from typing import Any

CURRENT_VERSION = "2026-11-02"

LEVELS: dict[int, dict[str, str]] = {
    0: {
        "name": "Desligado",
        "summary": "Nada é enviado à SEGARK. A reputação continua usando só as listas e a frota deste cliente.",
    },
    1: {
        "name": "Metadados",
        "summary": (
            "Envia, de arquivos detectados ou analisados: hash (SHA-256), tipo, tamanho, veredito do motor, "
            "nome e tipo da ameaça, regra, score, atributos do modelo de ML (vetor numérico opaco), quantos "
            "dispositivos viram o arquivo e a ação do analista (confirmou, falso positivo, liberou). Em troca, a "
            "reputação dos arquivos passa a consultar também a base global da SEGARK."
        ),
    },
    2: {
        "name": "Metadados e amostras automáticas",
        "summary": (
            "Tudo do nível 1, mais o próprio arquivo quando ele foi detectado ou é suspeito, já está na "
            "plataforma (coletado ou enviado da quarentena) e é um executável ou script: ELF, shell, Python, "
            "PHP ou JAR, até 32 MiB. Documentos, planilhas, imagens e dados de usuário nunca são enviados."
        ),
    },
    3: {
        "name": "Metadados, amostras automáticas e envio manual",
        "summary": (
            "Tudo do nível 2, mais o botão “Enviar para análise” nos alertas: o analista escolhe "
            "enviar um arquivo (com os mesmos limites de tipo e tamanho)."
        ),
    },
}

TERMS: dict[str, dict[str, Any]] = {
    "2026-11-02": {
        "title": "Compartilhar inteligência de ameaças com a SEGARK",
        "sections": [
            {
                "heading": "Finalidade",
                "body": (
                    "Os dados enviados servem só para detectar ameaças: melhorar regras, assinaturas e modelos de "
                    "detecção da SEGARK, calibrar falsos positivos e responder à consulta de reputação global de "
                    "arquivos. Não são usados para publicidade, perfil de pessoas nem vendidos a terceiros."
                ),
            },
            {
                "heading": "O que é enviado em cada nível",
                "body": " ".join(f"Nível {n} ({lv['name']}): {lv['summary']}" for n, lv in LEVELS.items()),
            },
            {
                "heading": "O que nunca é enviado",
                "body": (
                    "Nome do computador (hostname), nomes de usuário, endereços IP, linhas de comando e o "
                    "identificador deste cliente. Caminhos de arquivo são generalizados antes do envio (por "
                    "exemplo, /home/<user>/Downloads/<file>) e o cliente é identificado por um pseudônimo "
                    "calculado nesta plataforma, com um segredo que não sai dela."
                ),
            },
            {
                "heading": "Como é enviado e guardado",
                "body": (
                    "Em lotes assinados com a chave desta instalação, por conexão cifrada, autenticados pela "
                    "licença. Na SEGARK, os metadados ficam num banco separado e as amostras ficam cifradas, num "
                    "armazenamento separado dos arquivos públicos, com acesso só pelo laboratório de análise."
                ),
            },
            {
                "heading": "Retenção",
                "body": (
                    "Metadados: até 24 meses desde o último envio do mesmo arquivo. Amostras: até 12 meses desde o "
                    "recebimento. Depois disso são apagados automaticamente."
                ),
            },
            {
                "heading": "Revogação e apagamento",
                "body": (
                    "O administrador pode revogar a qualquer momento nesta tela. A revogação para o envio na hora, "
                    "descarta o que ainda não foi enviado e pede à SEGARK o apagamento de tudo o que foi recebido "
                    "deste cliente (metadados e amostras). O resultado do pedido de apagamento aparece nesta tela."
                ),
            },
            {
                "heading": "Quem aceita",
                "body": (
                    "Só um administrador deste cliente pode aceitar, mudar o nível ou revogar. Cada aceite registra "
                    "a versão destes termos, quem aceitou e quando, e vai para a trilha de auditoria."
                ),
            },
        ],
    }
}


def terms_view(version: str = CURRENT_VERSION) -> dict[str, Any]:
    t = TERMS[version]
    return {
        "version": version,
        "title": t["title"],
        "sections": t["sections"],
        "levels": [{"level": n, **lv} for n, lv in LEVELS.items()],
    }
