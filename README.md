# Ida e volta de um arquivo entre Windows e WSL2

O verificador grava duas linhas em UTF-8 no Windows, copia os bytes para um diretório privado e temporário na distribuição Linux e recupera o texto em outro arquivo no Windows. Mede SHA-256 na origem, no Linux e no retorno. Confere a versão 2 da distribuição, o kernel, o usuário sem privilégios no Linux, os acentos e a preservação das quebras de linha LF.

## Testes locais

Com Python 3.10 ou superior, execute `python -I -B roundtrip.py` para testar apenas o comparador. A saída `SELFTEST_JSON` lista quatro controles positivos e as doze entradas inválidas rejeitadas. Este modo funciona sem o WSL.

Em um Windows com WSL2 e uma distribuição Ubuntu já instalada, execute `python -I -B roundtrip.py --distro Ubuntu-24.04 --user usuario`. Substitua os dois valores pelo nome informado por `wsl --list --verbose` e pelo seu usuário Linux comum. A execução requer uma pasta /tmp gravável e as ferramentas básicas do GNU. O programa recusa o UID zero e distribuições internas de serviços.

## Teste de integração manual

O fluxo do GitHub Actions usa uma máquina Windows Server 2025 descartável e o comando oficial [wsl --install](https://learn.microsoft.com/windows/wsl/basic-commands). O fluxo verifica o próprio commit e executa os testes do comparador antes de preparar a distribuição. Na distribuição temporária, usa a conta sem privilégios `nobody` para os comandos diretos de leitura e gravação. O teste não requer servidor ou autenticação interativa.

O registro `ROUNDTRIP_JSON` contém o texto artificial da ida e da volta, os três hashes, os resultados dos controles, as versões observadas e o hash do programa. A falta do registro ou um código de saída diferente de zero impede concluir que o teste passou. Para medir a transferência, o programa usa a entrada e a saída binárias de `wsl.exe`. Não mede a montagem de unidades, o desempenho ou a persistência após reinicialização.

O fluxo aceita somente acionamento manual no ramo principal do repositório público de origem. Não envia artefatos nem utiliza cache.
