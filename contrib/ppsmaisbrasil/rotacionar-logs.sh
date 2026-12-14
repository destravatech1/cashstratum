#!/bin/sh
# PPS Mais Brasil: rotação dos logs do csproxy sem perder linha.
#
# ckproxy.log: renomeado para ckproxy.log.AAAAMMDD-HHMMSS quando passa de
#   LIMITE_MB. O proxy reabre o log por nome a cada 60 s (proclog em ckpool.c),
#   então as linhas desse minuto vão para o arquivo renomeado (mesmo inode) e
#   depois ele cria um ckproxy.log novo. Nada é truncado: quem lê por cursor
#   (o medidor) termina o arquivo antigo pelo inode e começa o novo do zero.
#   Os antigos são comprimidos depois de MANTER_LOG_DIAS e apagados depois de
#   APAGAR_LOG_DIAS.
# sharelog: as pastas <workinfoid> cujo arquivo mais novo tem mais de
#   SHARELOG_DIAS dias vão para um .tar.gz em ARQUIVO (auditoria do pagamento)
#   e só então saem de LOGS (regras na seção 2). O medidor lê só as últimas 6 h e esquece cursores
#   com mais de 2 dias, então pastas de 7 dias já foram lidas.
# Nunca toca em users/ nem em pool/.
#
# Uso: rotacionar-logs.sh [LOGS] [ARQUIVO]   (cron 1x/dia; SECO=1 só mostra)
set -eu
LOGS=${1:-/opt/csproxy-fork/logs}
ARQUIVO=${2:-/root/arquivo-pool/csproxy}
LIMITE_MB=${LIMITE_MB:-50}
MANTER_LOG_DIAS=${MANTER_LOG_DIAS:-2}
APAGAR_LOG_DIAS=${APAGAR_LOG_DIAS:-90}
SHARELOG_DIAS=${SHARELOG_DIAS:-7}
SECO=${SECO:-0}

faz() { if [ "$SECO" = 1 ]; then echo "SECO: $*"; else "$@"; fi; }
agora=$(date -u +%Y%m%d-%H%M%S)
[ "$SECO" = 1 ] || mkdir -p "$ARQUIVO"   # SECO=1 não cria nada

# 1) ckproxy.log
L="$LOGS/ckproxy.log"
if [ -f "$L" ] && [ "$(du -m "$L" | cut -f1)" -ge "$LIMITE_MB" ]; then
	faz mv "$L" "$L.$agora"
	echo "ckproxy.log -> ckproxy.log.$agora (o proxy cria o novo em até 60 s)"
fi
# comprime os girados com mais de MANTER_LOG_DIAS (já fechados e lidos)
find "$LOGS" -maxdepth 1 -name 'ckproxy.log.*' ! -name '*.gz' -mtime +"$MANTER_LOG_DIAS" \
	-exec sh -c 'for f; do if [ "$0" = 1 ]; then echo "SECO: gzip $f"; else gzip -9 "$f"; fi; done' "$SECO" {} +
find "$LOGS" -maxdepth 1 -name 'ckproxy.log.*.gz' -mtime +"$APAGAR_LOG_DIAS" \
	-exec sh -c 'for f; do if [ "$0" = 1 ]; then echo "SECO: rm $f"; else rm -f "$f"; fi; done' "$SECO" {} +

# 2) sharelog: pastas de altura de bloco (nome = altura em hex, 8 dígitos).
# O proxy cria uma pasta a cada bloco novo de CADA upstream (os 3 compradores),
# e só a do comprador que recebe máquinas ganha arquivos: pastas vazias são
# normais. Como as alturas de cadeias diferentes se misturam, a pasta em uso
# pode não ser a de nome mais alto. Por isso uma pasta só sai quando TUDO vale:
#   - a própria pasta (cuja data muda a cada arquivo criado nela) está sem
#     mudança há mais de SHARELOG_DIAS dias;
#   - nenhum arquivo dentro dela foi escrito nesse prazo;
#   - não está entre as PROTEGE pastas de nome mais alto nem entre as
#     PROTEGE mudadas por último.
PROTEGE=${PROTEGE:-20}
protegidas=$( { ls -1 "$LOGS" | grep -E '^[0-9a-f]{8}$' | sort | tail -n "$PROTEGE"
		ls -1td "$LOGS"/*/ | sed 's#/$##; s#.*/##' | grep -E '^[0-9a-f]{8}$' | head -n "$PROTEGE"; } | sort -u)
velhas=""
for d in "$LOGS"/*/; do
	d=${d%/}; n=$(basename "$d")
	echo "$n" | grep -Eq '^[0-9a-f]{8}$' || continue   # users/, pool/ e outras: nunca
	echo "$protegidas" | grep -qx "$n" && continue
	[ -n "$(find "$d" -maxdepth 0 -mtime -"$SHARELOG_DIAS" -print)" ] && continue
	[ -n "$(find "$d" -type f -mtime -"$SHARELOG_DIAS" -print -quit)" ] && continue
	velhas="$velhas $n"
done
if [ -n "$velhas" ]; then
	T="$ARQUIVO/sharelog-$agora.tar.gz"
	# shellcheck disable=SC2086
	faz tar -C "$LOGS" -czf "$T" $velhas
	# só apaga se o tar ficou legível e lista todas as pastas
	if [ "$SECO" = 1 ] || tar -tzf "$T" >/dev/null; then
		for n in $velhas; do faz rm -rf "${LOGS:?}/$n"; done
		echo "sharelog: $(echo $velhas | wc -w) pasta(s) arquivada(s) em $T"
	else
		echo "ERRO: $T ilegível; nada apagado" >&2; exit 1
	fi
fi
