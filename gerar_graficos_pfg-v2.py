#!/usr/bin/env python3
"""
Gerador de Gráficos para o Relatório Final de PFG (CryptoFUSE-Drive) - v2

Compatível com os arquivos JSON gerados tanto pelo `benchmark_pfg.py`
(`benchmark_cryptofuse.json` e `benchmark_nativo.json` — 1 a 50 MB, 50 a 1000 arquivos,
incluindo acesso aleatório) quanto pelo `benchmark_rapido.py`
(`benchmark_rapido_cryptofuse.json` e `benchmark_rapido_nativo.json`).

Figuras geradas em alta resolução (PNG 300 DPI e PDF vetorial para LaTeX):
1. fig1_throughput_comparativo: Vazão de Escrita e Leitura (ext4 vs. CryptoFUSE, escala log)
2. fig2_tempo_operacao_cryptofuse: Tempo de escrita e leitura no CryptoFUSE por tamanho
3. fig3_cifragem_nomes: Latência de listagem (readdir) e busca pontual (lookup/stat O(1))
4. fig4_criacao_arquivos: Tempo total de criação de múltiplos arquivos (ext4 vs. CryptoFUSE)
5. fig5_acesso_aleatorio: Latência média de acesso aleatório 4 KB (quando presente no JSON)

Uso:
    python3 gerar_graficos_pfg-v2.py
    python3 gerar_graficos_pfg-v2.py --cryptofuse benchmark_cryptofuse.json --nativo benchmark_nativo.json --saida graficos_pfg
"""

import os
import sys
import json
import argparse
import numpy as np
import matplotlib.pyplot as plt


# Estilo acadêmico limpo (adequado para relatórios em LaTeX)
plt.rcParams.update({
    "font.family": "sans-serif",
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.titleweight": "bold",
    "axes.labelsize": 10,
    "legend.fontsize": 9,
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "axes.grid": True,
    "grid.linestyle": "--",
    "grid.alpha": 0.4,
    "axes.axisbelow": True,
    "figure.dpi": 150,
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
})

COR_NATIVO = "#2B5C8F"      # Azul sóbrio
COR_CRYPTOFUSE = "#D95F02"  # Laranja queimado (alto contraste e acessível)


def carregar_json(caminho):
    if not os.path.exists(caminho):
        print(f"[ERRO] Arquivo não encontrado: '{caminho}'")
        sys.exit(1)
    with open(caminho, "r", encoding="utf-8") as f:
        return json.load(f)


def salvar_figura(fig, pasta_saida, nome_base, formatos):
    os.makedirs(pasta_saida, exist_ok=True)
    for fmt in formatos:
        caminho = os.path.join(pasta_saida, f"{nome_base}.{fmt}")
        fig.savefig(caminho, format=fmt)
        print(f"[OK] Gráfico salvo em: {caminho}")
    plt.close(fig)


def anotar_barras(ax, barras, formato="{:.1f}", offset_pts=3):
    for barra in barras:
        altura = barra.get_height()
        if altura <= 0:
            continue
        ax.annotate(
            formato.format(altura),
            xy=(barra.get_x() + barra.get_width() / 2, altura),
            xytext=(0, offset_pts),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8,
        )


def extrair_rotulo_tamanho(item):
    if "rotulo" in item:
        return item["rotulo"]
    if "tamanho_mb" in item:
        return f"{item['tamanho_mb']} MB"
    if "tamanho_kb" in item:
        kb = item["tamanho_kb"]
        return f"{kb} KB" if kb < 1024 else f"{kb / 1024:.1f} MB"
    return "?"


def extrair_tamanho_numerico_mb(item):
    if "tamanho_mb" in item:
        return float(item["tamanho_mb"])
    if "tamanho_kb" in item:
        return float(item["tamanho_kb"]) / 1024.0
    return 0.0


def extrair_secao_nomes(dados):
    if "listagem_nomes" in dados:
        return dados["listagem_nomes"]
    if "nomes" in dados:
        return dados["nomes"]
    return []


def extrair_lookup_ms(item):
    if "tempo_lookup_ms" in item:
        return item["tempo_lookup_ms"]
    return item.get("tempo_stat_ms", 0.0)


def gerar_grafico_throughput(dados_nativo, dados_cfs, pasta_saida, formatos):
    tp_nat = dados_nativo["throughput"]
    tp_cfs = dados_cfs["throughput"]

    rotulos = [extrair_rotulo_tamanho(item) for item in tp_cfs]
    x = np.arange(len(rotulos))
    largura = 0.36

    esc_nat = [item["vazao_escrita_mb_s"] for item in tp_nat]
    esc_cfs = [item["vazao_escrita_mb_s"] for item in tp_cfs]
    lei_nat = [item["vazao_leitura_mb_s"] for item in tp_nat]
    lei_cfs = [item["vazao_leitura_mb_s"] for item in tp_cfs]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.4))

    # Painel A: Escrita
    b1 = ax1.bar(x - largura / 2, esc_nat, largura, label="ext4 Nativo", color=COR_NATIVO)
    b2 = ax1.bar(x + largura / 2, esc_cfs, largura, label="CryptoFUSE", color=COR_CRYPTOFUSE)
    ax1.set_title("Vazão de Escrita Sequencial")
    ax1.set_xlabel("Tamanho do Arquivo")
    ax1.set_ylabel("Vazão (MB/s) — Escala Logarítmica")
    ax1.set_xticks(x)
    ax1.set_xticklabels(rotulos)
    ax1.set_yscale("log")
    ax1.set_ylim(bottom=max(1.0, min(esc_cfs) * 0.4), top=max(esc_nat) * 3.0)
    ax1.legend()
    anotar_barras(ax1, b1, "{:.0f}")
    anotar_barras(ax1, b2, "{:.1f}")

    # Painel B: Leitura
    b3 = ax2.bar(x - largura / 2, lei_nat, largura, label="ext4 Nativo", color=COR_NATIVO)
    b4 = ax2.bar(x + largura / 2, lei_cfs, largura, label="CryptoFUSE", color=COR_CRYPTOFUSE)
    ax2.set_title("Vazão de Leitura Sequencial")
    ax2.set_xlabel("Tamanho do Arquivo")
    ax2.set_ylabel("Vazão (MB/s) — Escala Logarítmica")
    ax2.set_xticks(x)
    ax2.set_xticklabels(rotulos)
    ax2.set_yscale("log")
    ax2.set_ylim(bottom=max(1.0, min(lei_cfs) * 0.4), top=max(lei_nat) * 3.5)
    ax2.legend()
    anotar_barras(ax2, b3, "{:.0f}")
    anotar_barras(ax2, b4, "{:.1f}")

    fig.suptitle("Comparativo de Desempenho de E/S: ext4 Nativo vs. CryptoFUSE", fontsize=12, fontweight="bold", y=1.02)
    plt.tight_layout()
    salvar_figura(fig, pasta_saida, "fig1_throughput_comparativo", formatos)


def gerar_grafico_tempo_operacao_cfs(dados_cfs, pasta_saida, formatos):
    tp_cfs = dados_cfs["throughput"]
    tamanhos_mb = np.array([extrair_tamanho_numerico_mb(item) for item in tp_cfs], dtype=float)
    rotulos = [extrair_rotulo_tamanho(item) for item in tp_cfs]
    tempos_esc = np.array([item["tempo_escrita_s"] for item in tp_cfs], dtype=float)
    tempos_lei = np.array([item["tempo_leitura_s"] for item in tp_cfs], dtype=float)

    fig, ax = plt.subplots(figsize=(6.8, 4.4))

    ax.plot(tamanhos_mb, tempos_esc, marker="o", linewidth=2, color=COR_CRYPTOFUSE, label="Escrita Sequencial")
    ax.plot(tamanhos_mb, tempos_lei, marker="s", linewidth=2, linestyle="--", color=COR_NATIVO, label="Leitura Sequencial")

    for x_val, y_esc, y_lei in zip(tamanhos_mb, tempos_esc, tempos_lei):
        ax.annotate(
            f"{y_esc:.3f}s",
            xy=(x_val, y_esc),
            xytext=(0, 8),
            textcoords="offset points",
            ha="center",
            fontsize=8,
            color=COR_CRYPTOFUSE,
        )
        if abs(y_esc - y_lei) > max(tempos_esc) * 0.05:
            ax.annotate(
                f"{y_lei:.3f}s",
                xy=(x_val, y_lei),
                xytext=(0, -13),
                textcoords="offset points",
                ha="center",
                fontsize=8,
                color=COR_NATIVO,
            )

    ax.set_title("Escalabilidade Linear de Tempo no CryptoFUSE")
    ax.set_xlabel("Tamanho do Arquivo")
    ax.set_ylabel("Tempo Médio (segundos)")
    ax.set_xticks(tamanhos_mb)
    ax.set_xticklabels(rotulos)
    ax.set_ylim(bottom=0, top=max(max(tempos_esc), max(tempos_lei)) * 1.18)
    ax.legend()

    plt.tight_layout()
    salvar_figura(fig, pasta_saida, "fig2_tempo_operacao_cryptofuse", formatos)


def gerar_grafico_nomes(dados_nativo, dados_cfs, pasta_saida, formatos):
    nomes_nat = extrair_secao_nomes(dados_nativo)
    nomes_cfs = extrair_secao_nomes(dados_cfs)
    if not nomes_nat or not nomes_cfs:
        return

    qtds = [item["quantidade_arquivos"] for item in nomes_cfs]
    list_nat = [item["tempo_listagem_ms"] for item in nomes_nat]
    list_cfs = [item["tempo_listagem_ms"] for item in nomes_cfs]
    lookup_nat = [extrair_lookup_ms(item) for item in nomes_nat]
    lookup_cfs = [extrair_lookup_ms(item) for item in nomes_cfs]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.4))

    # Painel A: Listagem de diretório (readdir)
    ax1.plot(qtds, list_nat, marker="s", linewidth=2, color=COR_NATIVO, label="ext4 Nativo")
    ax1.plot(qtds, list_cfs, marker="o", linewidth=2, color=COR_CRYPTOFUSE, label="CryptoFUSE")
    for x_val, y_val in zip(qtds, list_cfs):
        ax1.annotate(f"{y_val:.2f}", xy=(x_val, y_val), xytext=(0, 6),
                     textcoords="offset points", ha="center", fontsize=8, color=COR_CRYPTOFUSE)
    ax1.set_title("Latência de Listagem de Diretório (readdir)")
    ax1.set_xlabel("Quantidade de Arquivos no Diretório")
    ax1.set_ylabel("Tempo Médio (ms)")
    ax1.set_xticks(qtds)
    ax1.set_ylim(bottom=0, top=max(list_cfs) * 1.18)
    ax1.legend()

    # Painel B: Busca pontual (lookup / stat)
    ax2.plot(qtds, lookup_nat, marker="s", linewidth=2, color=COR_NATIVO, label="ext4 Nativo")
    ax2.plot(qtds, lookup_cfs, marker="o", linewidth=2, color=COR_CRYPTOFUSE, label="CryptoFUSE")
    for x_val, y_val in zip(qtds, lookup_cfs):
        ax2.annotate(f"{y_val:.3f}", xy=(x_val, y_val), xytext=(0, 6),
                     textcoords="offset points", ha="center", fontsize=8, color=COR_CRYPTOFUSE)
    ax2.set_title("Latência de Busca Pontual (lookup / stat)")
    ax2.set_xlabel("Quantidade de Arquivos no Diretório")
    ax2.set_ylabel("Tempo Médio por Arquivo (ms)")
    ax2.set_xticks(qtds)
    ax2.set_ylim(bottom=0, top=max(max(lookup_cfs), max(lookup_nat)) * 1.35)
    ax2.legend()

    fig.suptitle("Impacto da Cifragem Determinística de Nomes na Navegação", fontsize=12, fontweight="bold", y=1.02)
    plt.tight_layout()
    salvar_figura(fig, pasta_saida, "fig3_cifragem_nomes", formatos)


def gerar_grafico_criacao(dados_nativo, dados_cfs, pasta_saida, formatos):
    nomes_nat = extrair_secao_nomes(dados_nativo)
    nomes_cfs = extrair_secao_nomes(dados_cfs)
    if not nomes_nat or not nomes_cfs:
        return

    qtds = [item["quantidade_arquivos"] for item in nomes_cfs]
    x = np.arange(len(qtds))
    largura = 0.36

    cria_nat = [item["tempo_criacao_s"] for item in nomes_nat]
    cria_cfs = [item["tempo_criacao_s"] for item in nomes_cfs]

    fig, ax = plt.subplots(figsize=(6.8, 4.4))
    b1 = ax.bar(x - largura / 2, cria_nat, largura, label="ext4 Nativo", color=COR_NATIVO)
    b2 = ax.bar(x + largura / 2, cria_cfs, largura, label="CryptoFUSE", color=COR_CRYPTOFUSE)

    ax.set_title("Tempo Total de Criação de Múltiplos Arquivos Pequenos")
    ax.set_xlabel("Quantidade de Arquivos Criados")
    ax.set_ylabel("Tempo Total (segundos)")
    ax.set_xticks(x)
    ax.set_xticklabels([str(q) for q in qtds])
    ax.set_ylim(top=max(max(cria_cfs), max(cria_nat)) * 1.2)
    ax.legend()

    anotar_barras(ax, b1, "{:.3f}")
    anotar_barras(ax, b2, "{:.3f}")

    plt.tight_layout()
    salvar_figura(fig, pasta_saida, "fig4_criacao_arquivos", formatos)


def gerar_grafico_acesso_aleatorio(dados_nativo, dados_cfs, pasta_saida, formatos):
    ra_nat = dados_nativo.get("random_access")
    ra_cfs = dados_cfs.get("random_access")
    if not ra_nat or not ra_cfs:
        return

    arq_mb = ra_cfs.get("arquivo_mb", 50)
    n_leituras = ra_cfs.get("leituras_4kb", 200)
    lat_nat_us = ra_nat["latencia_media_ms"] * 1000.0
    lat_cfs_us = ra_cfs["latencia_media_ms"] * 1000.0

    fig, ax = plt.subplots(figsize=(5.6, 4.2))
    categorias = ["ext4 Nativo", "CryptoFUSE"]
    valores = [lat_nat_us, lat_cfs_us]
    barras = ax.bar(categorias, valores, width=0.45, color=[COR_NATIVO, COR_CRYPTOFUSE])

    ax.set_title(f"Acesso Aleatório (Blocos de 4 KB em Arquivo de {arq_mb} MB)")
    ax.set_ylabel("Latência Média por Leitura (µs)")
    ax.set_xlabel(f"Média de {n_leituras} leituras aleatórias com descritor aberto")
    ax.set_ylim(bottom=0, top=max(valores) * 1.25)

    anotar_barras(ax, barras, "{:.2f} µs")

    plt.tight_layout()
    salvar_figura(fig, pasta_saida, "fig5_acesso_aleatorio", formatos)


def imprimir_resumo_tabela(dados_nativo, dados_cfs):
    print("\n=== Resumo Comparativo: Vazão Sequencial ===")
    print(f"{'Tamanho':<10} | {'Esc. Nativo':>12} | {'Esc. CFS':>10} | {'Lei. Nativo':>13} | {'Lei. CFS':>10}")
    print("-" * 69)
    for nat, cfs in zip(dados_nativo["throughput"], dados_cfs["throughput"]):
        rotulo = extrair_rotulo_tamanho(cfs)
        print(
            f"{rotulo:<10} | "
            f"{nat['vazao_escrita_mb_s']:>9.2f} MB/s | "
            f"{cfs['vazao_escrita_mb_s']:>7.2f} MB/s | "
            f"{nat['vazao_leitura_mb_s']:>10.2f} MB/s | "
            f"{cfs['vazao_leitura_mb_s']:>7.2f} MB/s"
        )

    nomes_nat = extrair_secao_nomes(dados_nativo)
    nomes_cfs = extrair_secao_nomes(dados_cfs)
    if nomes_nat and nomes_cfs:
        print("\n=== Resumo Comparativo: Nomes (readdir / lookup) ===")
        print(f"{'Arquivos':<10} | {'List. Nat':>10} | {'List. CFS':>10} | {'Look. Nat':>11} | {'Look. CFS':>11}")
        print("-" * 66)
        for nat, cfs in zip(nomes_nat, nomes_cfs):
            print(
                f"{cfs['quantidade_arquivos']:<10} | "
                f"{nat['tempo_listagem_ms']:>7.3f} ms | "
                f"{cfs['tempo_listagem_ms']:>7.3f} ms | "
                f"{extrair_lookup_ms(nat):>8.4f} ms | "
                f"{extrair_lookup_ms(cfs):>8.4f} ms"
            )

    ra_nat = dados_nativo.get("random_access")
    ra_cfs = dados_cfs.get("random_access")
    if ra_nat and ra_cfs:
        print("\n=== Resumo Comparativo: Acesso Aleatório (4 KB) ===")
        print(f"ext4 Nativo: {ra_nat['latencia_media_ms'] * 1000:.2f} µs ({ra_nat['latencia_media_ms']:.4f} ms)")
        print(f"CryptoFUSE : {ra_cfs['latencia_media_ms'] * 1000:.2f} µs ({ra_cfs['latencia_media_ms']:.4f} ms)")


def main():
    parser = argparse.ArgumentParser(description="Gera gráficos do PFG a partir dos resultados de benchmark")
    parser.add_argument("--cryptofuse", default="benchmark_cryptofuse.json",
                        help="Caminho para o JSON de resultados do CryptoFUSE")
    parser.add_argument("--nativo", default="benchmark_nativo.json",
                        help="Caminho para o JSON de resultados do sistema nativo (ext4)")
    parser.add_argument("--saida", default="graficos_pfg",
                        help="Diretório onde os gráficos serão salvos")
    parser.add_argument("--formato", default="ambos", choices=["png", "pdf", "ambos"],
                        help="Formato de saída das figuras (png, pdf ou ambos)")
    args = parser.parse_args()

    formatos = ["png", "pdf"] if args.formato == "ambos" else [args.formato]

    dados_nativo = carregar_json(args.nativo)
    dados_cfs = carregar_json(args.cryptofuse)

    gerar_grafico_throughput(dados_nativo, dados_cfs, args.saida, formatos)
    gerar_grafico_tempo_operacao_cfs(dados_cfs, args.saida, formatos)
    gerar_grafico_nomes(dados_nativo, dados_cfs, args.saida, formatos)
    gerar_grafico_criacao(dados_nativo, dados_cfs, args.saida, formatos)
    gerar_grafico_acesso_aleatorio(dados_nativo, dados_cfs, args.saida, formatos)
    imprimir_resumo_tabela(dados_nativo, dados_cfs)


if __name__ == "__main__":
    main()
