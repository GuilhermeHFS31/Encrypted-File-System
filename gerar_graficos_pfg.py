#!/usr/bin/env python3
"""
Gerador de Gráficos para o Relatório Final de PFG (CryptoFUSE-Drive)

Lê os arquivos JSON gerados pelo `benchmark_rapido.py`
(`benchmark_rapido_cryptofuse.json` e `benchmark_rapido_nativo.json`)
e produz gráficos em alta resolução (PNG 300 DPI e PDF vetorial para LaTeX):

1. fig1_throughput_comparativo: Vazão de Escrita e Leitura (ext4 vs. CryptoFUSE, escala log)
2. fig2_tempo_escrita_cryptofuse: Curva de tempo de escrita no CryptoFUSE (evidência do gargalo O(N^2))
3. fig3_cifragem_nomes: Latência de listagem (readdir) e busca pontual (stat/lookup O(1))
4. fig4_criacao_arquivos: Tempo total de criação de múltiplos arquivos (ext4 vs. CryptoFUSE)

Uso:
    python3 gerar_graficos_pfg.py
    python3 gerar_graficos_pfg.py --cryptofuse benchmark_rapido_cryptofuse.json --nativo benchmark_rapido_nativo.json --saida graficos_pfg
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
COR_DESTAQUE = "#7570B3"    # Roxo suave para curva de referência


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


def gerar_grafico_throughput(dados_nativo, dados_cfs, pasta_saida, formatos):
    tp_nat = dados_nativo["throughput"]
    tp_cfs = dados_cfs["throughput"]

    rotulos = [item["rotulo"] for item in tp_cfs]
    x = np.arange(len(rotulos))
    largura = 0.36

    esc_nat = [item["vazao_escrita_mb_s"] for item in tp_nat]
    esc_cfs = [item["vazao_escrita_mb_s"] for item in tp_cfs]
    lei_nat = [item["vazao_leitura_mb_s"] for item in tp_nat]
    lei_cfs = [item["vazao_leitura_mb_s"] for item in tp_cfs]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.3))

    # Painel A: Escrita
    b1 = ax1.bar(x - largura / 2, esc_nat, largura, label="ext4 Nativo", color=COR_NATIVO)
    b2 = ax1.bar(x + largura / 2, esc_cfs, largura, label="CryptoFUSE", color=COR_CRYPTOFUSE)
    ax1.set_title("Vazão de Escrita Sequencial")
    ax1.set_xlabel("Tamanho do Arquivo")
    ax1.set_ylabel("Vazão (MB/s) — Escala Logarítmica")
    ax1.set_xticks(x)
    ax1.set_xticklabels(rotulos)
    ax1.set_yscale("log")
    ax1.set_ylim(bottom=max(0.05, min(esc_cfs) * 0.5), top=max(esc_nat) * 2.5)
    ax1.legend()
    anotar_barras(ax1, b1, "{:.0f}")
    anotar_barras(ax1, b2, "{:.2f}")

    # Painel B: Leitura
    b3 = ax2.bar(x - largura / 2, lei_nat, largura, label="ext4 Nativo", color=COR_NATIVO)
    b4 = ax2.bar(x + largura / 2, lei_cfs, largura, label="CryptoFUSE", color=COR_CRYPTOFUSE)
    ax2.set_title("Vazão de Leitura Sequencial")
    ax2.set_xlabel("Tamanho do Arquivo")
    ax2.set_ylabel("Vazão (MB/s) — Escala Logarítmica")
    ax2.set_xticks(x)
    ax2.set_xticklabels(rotulos)
    ax2.set_yscale("log")
    ax2.set_ylim(bottom=max(0.05, min(lei_cfs) * 0.5), top=max(lei_nat) * 2.5)
    ax2.legend()
    anotar_barras(ax2, b3, "{:.0f}")
    anotar_barras(ax2, b4, "{:.2f}")

    fig.suptitle("Comparativo de Desempenho de E/S: ext4 Nativo vs. CryptoFUSE", fontsize=12, fontweight="bold", y=1.02)
    plt.tight_layout()
    salvar_figura(fig, pasta_saida, "fig1_throughput_comparativo", formatos)


def gerar_grafico_tempo_escrita_cfs(dados_cfs, pasta_saida, formatos):
    tp_cfs = dados_cfs["throughput"]
    tamanhos_kb = np.array([item["tamanho_kb"] for item in tp_cfs], dtype=float)
    rotulos = [item["rotulo"] for item in tp_cfs]
    tempos_esc = np.array([item["tempo_escrita_s"] for item in tp_cfs], dtype=float)
    tempos_lei = np.array([item["tempo_leitura_s"] for item in tp_cfs], dtype=float)

    fig, ax = plt.subplots(figsize=(6.8, 4.3))

    ax.plot(tamanhos_kb, tempos_esc, marker="o", linewidth=2, color=COR_CRYPTOFUSE, label="Escrita (Read-Modify-Write)")
    ax.plot(tamanhos_kb, tempos_lei, marker="s", linewidth=2, linestyle="--", color=COR_NATIVO, label="Leitura Sequencial")

    for x_val, y_val in zip(tamanhos_kb, tempos_esc):
        ax.annotate(
            f"{y_val:.3f}s",
            xy=(x_val, y_val),
            xytext=(0, 7),
            textcoords="offset points",
            ha="center",
            fontsize=8,
            color=COR_CRYPTOFUSE,
        )

    ax.set_title("Tempo de Operação no CryptoFUSE por Tamanho de Arquivo")
    ax.set_xlabel("Tamanho do Arquivo")
    ax.set_ylabel("Tempo Médio (segundos)")
    ax.set_xticks(tamanhos_kb)
    ax.set_xticklabels(rotulos)
    ax.legend()

    plt.tight_layout()
    salvar_figura(fig, pasta_saida, "fig2_tempo_operacao_cryptofuse", formatos)


def gerar_grafico_nomes(dados_nativo, dados_cfs, pasta_saida, formatos):
    nomes_nat = dados_nativo["nomes"]
    nomes_cfs = dados_cfs["nomes"]

    qtds = [item["quantidade_arquivos"] for item in nomes_cfs]
    list_nat = [item["tempo_listagem_ms"] for item in nomes_nat]
    list_cfs = [item["tempo_listagem_ms"] for item in nomes_cfs]
    stat_nat = [item["tempo_stat_ms"] for item in nomes_nat]
    stat_cfs = [item["tempo_stat_ms"] for item in nomes_cfs]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.3))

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
    ax1.legend()

    # Painel B: Busca pontual (stat / lookup)
    ax2.plot(qtds, stat_nat, marker="s", linewidth=2, color=COR_NATIVO, label="ext4 Nativo")
    ax2.plot(qtds, stat_cfs, marker="o", linewidth=2, color=COR_CRYPTOFUSE, label="CryptoFUSE")
    for x_val, y_val in zip(qtds, stat_cfs):
        ax2.annotate(f"{y_val:.3f}", xy=(x_val, y_val), xytext=(0, 6),
                     textcoords="offset points", ha="center", fontsize=8, color=COR_CRYPTOFUSE)
    ax2.set_title("Latência de Busca Pontual (stat / lookup)")
    ax2.set_xlabel("Quantidade de Arquivos no Diretório")
    ax2.set_ylabel("Tempo Médio por Arquivo (ms)")
    ax2.set_xticks(qtds)
    ax2.set_ylim(bottom=0, top=max(max(stat_cfs), max(stat_nat)) * 1.35)
    ax2.legend()

    fig.suptitle("Impacto da Cifragem Determinística de Nomes na Navegação", fontsize=12, fontweight="bold", y=1.02)
    plt.tight_layout()
    salvar_figura(fig, pasta_saida, "fig3_cifragem_nomes", formatos)


def gerar_grafico_criacao(dados_nativo, dados_cfs, pasta_saida, formatos):
    nomes_nat = dados_nativo["nomes"]
    nomes_cfs = dados_cfs["nomes"]

    qtds = [item["quantidade_arquivos"] for item in nomes_cfs]
    x = np.arange(len(qtds))
    largura = 0.36

    cria_nat = [item["tempo_criacao_s"] for item in nomes_nat]
    cria_cfs = [item["tempo_criacao_s"] for item in nomes_cfs]

    fig, ax = plt.subplots(figsize=(6.8, 4.3))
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


def imprimir_resumo_tabela(dados_nativo, dados_cfs):
    print("\n=== Resumo Comparativo (para conferência no relatório) ===")
    print(f"{'Tamanho':<10} | {'Esc. Nativo':>12} | {'Esc. CFS':>10} | {'Lei. Nativo':>12} | {'Lei. CFS':>10}")
    print("-" * 68)
    for nat, cfs in zip(dados_nativo["throughput"], dados_cfs["throughput"]):
        print(
            f"{cfs['rotulo']:<10} | "
            f"{nat['vazao_escrita_mb_s']:>9.2f} MB/s | "
            f"{cfs['vazao_escrita_mb_s']:>7.2f} MB/s | "
            f"{nat['vazao_leitura_mb_s']:>9.2f} MB/s | "
            f"{cfs['vazao_leitura_mb_s']:>7.2f} MB/s"
        )


def main():
    parser = argparse.ArgumentParser(description="Gera gráficos do PFG a partir dos resultados do benchmark_rapido.py")
    parser.add_argument("--cryptofuse", default="benchmark_rapido_cryptofuse.json",
                        help="Caminho para o JSON de resultados do CryptoFUSE")
    parser.add_argument("--nativo", default="benchmark_rapido_nativo.json",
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
    gerar_grafico_tempo_escrita_cfs(dados_cfs, args.saida, formatos)
    gerar_grafico_nomes(dados_nativo, dados_cfs, args.saida, formatos)
    gerar_grafico_criacao(dados_nativo, dados_cfs, args.saida, formatos)
    imprimir_resumo_tabela(dados_nativo, dados_cfs)


if __name__ == "__main__":
    main()
