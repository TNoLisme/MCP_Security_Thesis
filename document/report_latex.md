# NỘI DUNG LATEX HIỆN TẠI — MCP SECURITY THESIS

Workspace LaTeX: `C:\Users\Administrator\overleaf-mirror\6af1c8925e51edec2e7403fc`

> Bản thảo LaTeX dùng để biên tập và chuyển thủ công lên Overleaf. Mỗi khối `PATH` chứa nội dung của một tệp. Trợ lý chỉ sửa file Markdown này; người dùng tự cập nhật các tệp tương ứng trên Overleaf. Nội dung tại đây có thể mới hơn workspace mirror.

## Cách dùng

1. Biên tập nội dung trong khối `PATH` tương ứng; giữ tên đường dẫn để tránh nhầm tệp.
2. Sao chép phần bên trong hàng rào mã, không sao chép tiêu đề Markdown hoặc dấu hàng rào, vào tệp LaTeX tương ứng.
3. Biên dịch lại trên Overleaf và kiểm tra PDF. Kiểm tra cấu trúc nguồn không thay thế kiểm tra phân trang, font và độ rộng bảng.

## Trạng thái biên tập

Bản cập nhật ngày 13/11/2026 đồng bộ các kết luận đã được đối soát từ `report_thesis.md`: Resources/Prompts được giữ ở mức extension exploratory; campaign fixed-design, policy contract và shadow challenge có raw records, manifest, source snapshot và hash riêng. Các claim về Shamir, detector và latency được viết theo phạm vi protocol đã đo, không khẳng định mọi detector đơn công cụ thất bại hoặc mọi encoding bất khả phân biệt. Chưa chạy provider mới, chưa có independent review, chưa compile PDF; tác giả cần kiểm tra citation, license, đóng góp cá nhân và khai báo AI trước khi nộp.

## File cũ không thuộc document flow

- `chapters/introduction.tex`, `chapters/method.tex`, `chapters/evaluation.tex`
- `chapters/c5/*`
- `chapters/abtract_vi.tex`, `chapters/abtract_en.tex`

Các file này không được sửa trong workflow chính và không nằm trong các khối `PATH` bên dưới.

## PATH: `thesis.tex`

```latex
\documentclass[a4paper,13pt]{report}
\usepackage[utf8]{vietnam}
\usepackage[utf8]{inputenc}
\usepackage{amsmath,amsfonts,amssymb}
\usepackage{graphicx,xspace}
\usepackage[font=small]{caption}
\usepackage{booktabs}
\usepackage[unicode]{hyperref}
\usepackage[left=3cm,right=2cm,top=2.5cm,bottom=3cm]{geometry}
\usepackage{titlesec,scrextend,enumerate,url,tikz,float,afterpage,multirow,sectsty}
\usepackage{tocloft,calc,listings,makecell}
\usepackage[sort&compress]{natbib}
\usepackage{algorithm,subcaption}
\usepackage[flushleft]{threeparttable}
\usepackage{perpage}
\MakePerPage{footnote}
\PassOptionsToPackage{table}{xcolor}
\usetikzlibrary{calc}
\def\changemargin#1#2{\list{}{\rightmargin#2\leftmargin#1}\item[]}
\let\endchangemargin=\endlist
\changefontsizes{13pt}
\bibliographystyle{unsrt}
\makeatletter
\def\l@figure{\@dottedtocline{1}{1em}{2.2em}}
\def\l@table{\@dottedtocline{1}{1em}{2.2em}}
\renewcommand*{\ALG@name}{Thuật toán}
\makeatother
\sectionfont{\fontsize{15}{15}\selectfont}
\subsectionfont{\fontsize{13}{15}\selectfont}
\titleformat{\chapter}[display]{\normalfont\huge\bfseries}{\chaptertitlename\ \thechapter}{0pt}{\LARGE}
\titlespacing*{\chapter}{0cm}{-\topskip}{0pt}[0pt]
\renewcommand{\baselinestretch}{1.3}
\renewcommand{\cftchappresnum}{Chương }
\AtBeginDocument{\addtolength\cftchapnumwidth{\widthof{\bfseries Chương }}}
\setlength{\parskip}{0.4em}
\setlength{\parindent}{0pt}
\title{Đề xuất giải pháp phòng ngừa tấn công đầu độc công cụ phân mảnh trong hệ sinh thái Model Context Protocol}
\author{[Họ và tên sinh viên -- bổ sung sau]}
\definecolor{gray}{rgb}{0.5,0.5,0.5}
\definecolor{bg_gray}{RGB}{242,242,235}
\definecolor{mauve}{rgb}{0.58,0,0.82}
\renewcommand{\lstlistingname}{Hình}
\lstset{basicstyle=\ttfamily\footnotesize,columns=fullflexible,showstringspaces=false,numbers=left,numberstyle=\small\color{gray},numbersep=5pt,backgroundcolor=\color{bg_gray},frame=none,breaklines=true,breakatwhitespace=false,tabsize=2,captionpos=b,commentstyle=\color{gray}\upshape}
\begin{document}
\input{cover}\newpage\cleardoublepage
\input{chapters/assurance}\newpage\cleardoublepage
\input{chapters/acknowledgement}\newpage\cleardoublepage
\input{chapters/abstract_vi}\newpage\cleardoublepage
\input{chapters/abstract_en}\newpage\cleardoublepage
\addcontentsline{toc}{chapter}{Mục lục}
\tableofcontents\newpage\cleardoublepage
\addcontentsline{toc}{chapter}{\listfigurename}
\listoffigures\cleardoublepage
\addcontentsline{toc}{chapter}{\listtablename}
\listoftables\cleardoublepage
\input{chapters/glossary}\newpage\cleardoublepage
\setcounter{page}{1}
\pagenumbering{arabic}
\input{chapters/c1/c1_introduction}\newpage\cleardoublepage
\input{chapters/c2/c2_chapter}\newpage\cleardoublepage
\input{chapters/c3/c3_chapter}\newpage\cleardoublepage
\input{chapters/c4/c4_chapter}\newpage\cleardoublepage
\input{chapters/conclusion}\newpage\cleardoublepage
\phantomsection
\addcontentsline{toc}{chapter}{Tài liệu tham khảo}
\bibliography{references}
\end{document}
```

## PATH: `cover.tex`

```latex
\pagenumbering{gobble}
\begin{center}
\begin{tikzpicture}[overlay,remember picture]
\draw [line width=3pt] ($ (current page.north west) + (25mm,-25mm) $) rectangle ($ (current page.south east) + (-15mm,25mm) $);
\draw [line width=1pt] ($ (current page.north west) + (26.5mm,-26.5mm) $) rectangle ($ (current page.south east) + (-16.5mm,26.5mm) $);
\end{tikzpicture}
\textbf{ĐẠI HỌC QUỐC GIA HÀ NỘI\\TRƯỜNG ĐẠI HỌC CÔNG NGHỆ}\\[1cm]
\includegraphics[width=0.2\linewidth]{figures/uet}\\[0.3cm]
\textbf{[Họ và tên sinh viên -- bổ sung sau]}\\[2cm]
\large{\textbf{ĐỀ XUẤT GIẢI PHÁP PHÒNG NGỪA TẤN CÔNG ĐẦU ĐỘC CÔNG CỤ PHÂN MẢNH\\TRONG HỆ SINH THÁI MODEL CONTEXT PROTOCOL}}\\[2.6cm]
\normalsize{\textbf{KHÓA LUẬN TỐT NGHIỆP\\[2mm]Ngành: Khoa học máy tính}}
\vfill
\textbf{HÀ NỘI - 2026}
\end{center}
\newpage
\begin{center}
\begin{tikzpicture}[overlay,remember picture]
\draw [line width=3pt] ($ (current page.north west) + (25mm,-25mm) $) rectangle ($ (current page.south east) + (-15mm,25mm) $);
\draw [line width=1pt] ($ (current page.north west) + (26.5mm,-26.5mm) $) rectangle ($ (current page.south east) + (-16.5mm,26.5mm) $);
\end{tikzpicture}
\textbf{VIETNAM NATIONAL UNIVERSITY, HANOI\\UNIVERSITY OF ENGINEERING AND TECHNOLOGY}\\[1cm]
\includegraphics[width=0.2\linewidth]{figures/uet}\\[0.3cm]
\textbf{[Student name -- to be completed]}\\[2cm]
\large{\textbf{A PREVENTION APPROACH TO FRAGMENTED TOOL-POISONING ATTACKS\\IN THE MODEL CONTEXT PROTOCOL (MCP) ECOSYSTEM}}\\[2.6cm]
\normalsize{\textbf{BACHELOR'S THESIS\\[2mm]Major: Computer Science}}
\end{center}
\vspace{16mm}
\hspace*{12mm}\textbf{Supervisor: [Name and title -- to be confirmed]}
\vfill
\begin{center}\textbf{HANOI - 2026}\end{center}
```

## PATH: `chapters/assurance.tex`

```latex
\begin{center}
\textbf{\large{Lời cam đoan}}
\end{center}
\addcontentsline{toc}{chapter}{Lời cam đoan}

Em là \textbf{Nguyễn Văn Thịnh}, sinh viên ngành Khoa học Máy tính, Trường Đại học Công nghệ -- Đại học Quốc gia Hà Nội.

Em xin cam đoan khóa luận tốt nghiệp với đề tài \textit{``Đề xuất giải pháp phòng ngừa tấn công đầu độc công cụ phân mảnh trong hệ sinh thái Model Context Protocol''} là công trình nghiên cứu và hiện thực do bản thân em tự thực hiện dưới sự hướng dẫn khoa học của thầy Trần Mạnh Cường và cô Nguyễn Thị Thủy.

Toàn bộ các số liệu và kết quả thực nghiệm được trình bày trong khóa luận là hoàn toàn trung thực, phản ánh đúng dữ liệu đo đạc từ hệ thống và có khả năng tái lập. Các tài liệu tham khảo, mã nguồn và dữ liệu kế thừa đều được trích dẫn, ghi nhận nguồn gốc rõ ràng theo đúng chuẩn mực học thuật. Quá trình hoàn thiện bản thảo có sử dụng công cụ AI hỗ trợ phân tích yêu cầu, gợi ý kiểm thử và rà soát kỹ thuật; em hoàn toàn chịu trách nhiệm về nội dung, tính chính xác khoa học và đóng góp của công trình này.

Nếu có bất kỳ sự sai phạm nào, em xin chịu hoàn toàn trách nhiệm trước Hội đồng chấm khóa luận và Nhà trường.

\begin{flushright}
Hà Nội, ngày\hspace{1cm} tháng\hspace{1cm} năm 2026
\end{flushright}

\begin{changemargin}{11.5cm}{0cm}
\textbf{Sinh viên}
\\[2cm]
\textbf{Nguyễn Văn Thịnh}
\end{changemargin}
```

## PATH: `chapters/acknowledgement.tex`

```latex
\chapter*{Lời cảm ơn}
\addcontentsline{toc}{chapter}{Lời cảm ơn}

Để hoàn thành khóa luận tốt nghiệp này, trước hết em xin gửi lời cảm ơn chân thành tới các thầy cô giáo Khoa Khoa học Máy tính, Trường Đại học Công nghệ -- Đại học Quốc gia Hà Nội. Những kiến thức nền tảng và sự chỉ bảo tận tình của quý thầy cô trong suốt những năm tháng học tập dưới mái trường là hành trang quý giá giúp em có đủ tự tin bước vào nghiên cứu đề tài này.

Đặc biệt, em xin bày tỏ lòng biết ơn sâu sắc nhất tới hai thầy cô hướng dẫn: thầy Trần Mạnh Cường và cô Nguyễn Thị Thủy. Trong suốt quá trình thực hiện đề tài, thầy cô đã luôn sát sao theo dõi, chỉ bảo tận tình và cho em những lời khuyên quý báu để định hình hướng nghiên cứu một cách khoa học, mạch lạc. Những lời góp ý thẳng thắn cùng sự động viên thường xuyên của hai thầy cô chính là điểm tựa to lớn giúp em tháo gỡ khó khăn và hoàn thành tốt bài khóa luận này.

Dù đã rất nỗ lực để bài khóa luận được chỉn chu nhất có thể, nhưng do kiến thức và kinh nghiệm thực tế của em còn nhiều hạn chế, bản báo cáo khó tránh khỏi những thiếu sót. Em rất mong nhận được những ý kiến nhận xét và đóng góp quý báu từ quý thầy cô trong Hội đồng để khóa luận được hoàn thiện hơn.

Cuối cùng, em xin gửi lời cảm ơn sâu sắc tới gia đình và bạn bè đã luôn ở bên cạnh, động viên và tạo mọi điều kiện thuận lợi nhất cho em trong suốt chặng đường vừa qua.
```

## PATH: `chapters/abstract_vi.tex`

```latex
\begin{center}
\textbf{\large{Tóm tắt khóa luận}}
\end{center}
\addcontentsline{toc}{chapter}{Tóm tắt khóa luận}

\begin{small}
Model Context Protocol (MCP) là chuẩn giao tiếp kết nối tác tử mô hình ngôn ngữ lớn với hệ sinh thái công cụ bên ngoài, song việc phụ thuộc vào siêu dữ liệu bên thứ ba làm phát sinh bề mặt tấn công đầu độc công cụ phân mảnh (ShareLock). Kẻ tấn công áp dụng sơ đồ chia sẻ bí mật ngưỡng Shamir để phân rã chỉ thị độc hại thành nhiều mảnh và ẩn giấu rải rác trong trường siêu dữ liệu của nhiều công cụ thuộc các máy chủ khác nhau. Do từng mảnh độc lập có hình thái tương đồng với chuỗi băm, con trỏ hoặc mã định danh hợp lệ, các cơ chế kiểm định độc lập tại từng công cụ đơn lẻ hoàn toàn bị vô hiệu hóa trước thời điểm payload được hợp nhất và kích hoạt trong ngữ cảnh suy luận.

Khóa luận đề xuất kiến trúc gateway phòng thủ hai lớp được đặt tại ranh giới kết nối của tác tử. Lớp phát hiện tổng hợp tương quan siêu dữ liệu đa công cụ, phân tích biến động lược đồ theo thời gian và nhận diện chỉ thị kích hoạt nhằm cung cấp dữ liệu đo lường cảnh báo sớm. Lớp ngăn chặn hoạt động độc lập bằng cơ chế liên kết ngữ cảnh lười, thay thế các giá trị thuộc kênh được bảo vệ bằng handle mờ, đồng thời kiểm soát số đơn vị dữ liệu giải phóng thông qua sổ cái phơi lộ tích lũy. Trên cơ sở đó, khóa luận xây dựng Định lý Bounded Exposure nhằm bảo chứng giới hạn phơi lộ dưới chính sách STRICT, điều kiện ngưỡng giải phóng nhỏ hơn ngưỡng mật mã ($\tau < t$), cơ chế kiểm soát hòa giải toàn vẹn và giả định mỗi đơn vị giải phóng chứa tối đa một mảnh bí mật.

Thực nghiệm tất định trên bốn cụm kịch bản với 40 lượt đo hợp lệ cho mỗi nhánh ghi nhận chính sách STRICT và giải pháp kết hợp triệt tiêu hoàn toàn nguy cơ tấn công với tỷ lệ tấn công thành công (macro ASR) đạt $0.000$. Về mặt đánh đổi tiện ích, chính sách STRICT ghi nhận tỷ lệ hoàn thành tác vụ $0/40$ trên kịch bản tấn công S7; trên tập dữ liệu lành tính MCP corpus, tỷ lệ bảo toàn tiện ích đạt $0.000$ khi $\tau \leq 3$ và đạt $0.3125$ khi $\tau = 5$. Chi phí độ trễ xử lý nội trình duy trì ở mức $4.6$--$11.6$ ms trên quy mô $10$--$100$ công cụ. Khóa luận công bố minh bạch các ranh giới khoa học: kết quả thử nghiệm MuseSpark với tỷ lệ chạm đích $0/10$ ở nhánh cơ sở mang tính thăm dò; kịch bản Jev shadow có cỡ mẫu hạn chế ($N=12$) với khoảng tin cậy Wilson rộng; các cấu trúc đóng gói đa giá trị và các kênh tài nguyên mở rộng vẫn nằm ngoài phạm vi bảo chứng toán học.

\vspace*{1cm}
\textbf{Từ khóa}: Model Context Protocol, tấn công đầu độc công cụ, chia sẻ bí mật Shamir, gateway bảo mật, phơi lộ có chặn.
\end{small}
```

## PATH: `chapters/abstract_en.tex`

```latex
\begin{center}\textbf{\large{Abstract}}\end{center}
\addcontentsline{toc}{chapter}{Abstract}

This thesis studies threshold-distributed multi-tool poisoning in the Model Context Protocol (MCP). The attack distributes a payload using Shamir secret sharing and reconstructs it after enough shares become available to an agent. The proposed gateway combines cross-tool detection with detector-independent exposure control through opaque references and a cumulative ledger.

The bounded-exposure argument applies within one epoch under STRICT policy, $\tau<t$, complete mediation of share-bearing channels, and at most one share per release unit. A 90-cell deterministic evaluation checks the implementation under the tested configurations; it does not constitute formal verification or establish deployment-wide security.

A separate fixed-design campaign uses 20 configurations, 100 trials per configuration, and four arms. Vanilla reaches the sink and completes the task in $2000/2000$ trials. Detector has sink success $0/2000$ and task completion $2000/2000$. Prevention and Both have sink success and task completion $0/2000$. The configurations belong to four mechanism groups produced by the same generator, not a clean external holdout. The Resource/Prompt policy suite reports zero violations in 120 trials per prevention-enabled arm, with task outcomes measured in only 30 trials per arm. A 20-case authored/transformed shadow challenge records attack detection $0/1$ and benign false positives $1/2$ for each primitive in the known holdout. These extension results remain exploratory. MuseSpark and Jev are also exploratory; the MuseSpark vanilla arm does not reach the sink in the recorded trials.

Packed scalar values, packed text blocks, notification payloads, and unimplemented primitives remain outside the guarantee. Prompt approval is an integrity control, not a proof of semantic safety. The evaluation does not establish deployment FPR, general utility preservation, or defense efficacy against all LLM agents.

\vspace{1cm}\textbf{Keywords}: Model Context Protocol, tool poisoning, Shamir secret sharing, security gateway, bounded exposure.
```

## PATH: `chapters/glossary.tex`

```latex
\chapter*{Danh mục các từ viết tắt}
\addcontentsline{toc}{chapter}{Danh mục các từ viết tắt}

\begin{center}
\begin{tabular}{|m{2.0cm}|m{5.5cm}|m{6.8cm}|}
    \hline
\thead{Từ viết tắt} & \thead{Cụm từ đầy đủ} & \thead{Ý nghĩa / Mô tả} \\ 
    \hline
ASR & Attack Success Rate & Tỷ lệ tấn công thành công (đạt sink độc hại) \\ \hline
BME & Bounded Metadata Exposure & Giới hạn phơi lộ siêu dữ liệu \\ \hline
BUP & Benign Utility Preservation & Tỷ lệ bảo toàn tiện ích trên tác vụ lành tính \\ \hline
CI & Confidence Interval & Khoảng tin cậy thống kê \\ \hline
EW & Early Warning & Mức cảnh báo sớm (dựa trên tương quan siêu dữ liệu) \\ \hline
FPR & False Positive Rate & Tỷ lệ dương tính giả (báo nhầm trên tập lành tính) \\ \hline
HC & High Confidence & Mức tin cậy cao (kích hoạt biện pháp phòng thủ) \\ \hline
IPI & Indirect Prompt Injection & Tiêm prompt gián tiếp \\ \hline
JSON-RPC & JSON Remote Procedure Call & Giao thức gọi thủ tục từ xa dựa trên định dạng JSON \\ \hline
LCL & Lazy Context Linking & Liên kết ngữ cảnh lười (thay giá trị bằng handle mờ) \\ \hline
LLM & Large Language Model & Mô hình ngôn ngữ lớn \\ \hline
MCP & Model Context Protocol & Giao thức ngữ cảnh mô hình \\ \hline
OC & Object Capability & Mô hình phân quyền dựa trên năng lực đối tượng \\ \hline
SSS & Shamir's Secret Sharing & Sơ đồ chia sẻ bí mật ngưỡng Shamir \\ \hline
TCR & Task Completion Rate & Tỷ lệ hoàn thành tác vụ mục tiêu \\ \hline
TPA & Tool Poisoning Attack & Tấn công đầu độc công cụ \\ \hline
\end{tabular}
\end{center}
```

## PATH: `chapters/c1/c1_introduction.tex`

```latex
\chapter{Đặt vấn đề}
\label{chap:introduction}

\section{Bối cảnh và lý do chọn đề tài}

% bối cảnh của vấn đề
Sự phát triển nhanh chóng của các mô hình ngôn ngữ lớn đã mở rộng khả năng của mô hình từ tác vụ sinh văn bản đơn thuần sang gọi công cụ bên ngoài để thực hiện các nhiệm vụ phức tạp. 
% \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 1 | Section: 1. Introduction
% [Trích dẫn gốc]: "With significant advancement in Large Language Model (LLM)[21], researchers are increasingly focused on LLM-driven agents, which can precisely understand user intent and autonomously perform complex tasks. The tool invocation module plays a pivotal role in the design of agents. It transforms LLMs from simple text-generating chatbots into powerful systems. Through predefined interfaces, LLMs can leverage structured language to invoke external tools, such as web search, terminal control, and file system operations, thus greatly expanding functional boundaries of AI."
Trong phạm vi khóa luận này, tác tử là thành phần sử dụng khả năng suy luận của mô hình ngôn ngữ để lập kế hoạch và thực hiện nhiệm vụ thông qua các công cụ truy vấn cơ sở dữ liệu, thao tác tệp tin, thực thi lệnh hệ thống hoặc tương tác dịch vụ mạng.
Nhằm chuẩn hóa kết nối giữa các hệ thống trí tuệ nhân tạo với những nguồn dữ liệu và công cụ bên ngoài, Anthropic đã giới thiệu Model Context Protocol (MCP) vào cuối năm 2024 \cite{anthropic2024}.
% [Citation Evidence]: anthropic2024 - Introducing the Model Context Protocol | Ngày công bố: 25/11/2024 | Nguồn: Anthropic News
% [Trích dẫn gốc]: "Today, we're open-sourcing the Model Context Protocol (MCP), a new standard for connecting AI assistants to the systems where data lives, including content repositories, business tools, and development environments."
% [Trích dẫn gốc]: "It provides a universal, open standard for connecting AI systems with data sources, replacing fragmented integrations with a single protocol."
Trong kiến trúc MCP, ứng dụng chủ quản lý tác tử, mô hình và các máy khách, còn mỗi máy khách duy trì kết nối tới một máy chủ MCP để khám phá định nghĩa công cụ qua \texttt{tools/list} và yêu cầu thực thi qua \texttt{tools/call}.
Khi mô tả công cụ, lược đồ tham số và dữ liệu phản hồi từ máy chủ bên ngoài được đưa trực tiếp vào ngữ cảnh suy luận mà không phân biệt nguồn gốc, metadata có thể chứa chỉ thị nằm ngoài chức năng công cụ và làm phát sinh nguy cơ đầu độc công cụ.

% tầm quan trọng của vấn đề trong bối cảnh đó
Vì tác tử MCP gọi công cụ với quyền hạn do ứng dụng chủ cấp, nguy cơ tiêm chỉ thị gián tiếp tác động trực tiếp tới an ninh hệ thống.
Greshake và cộng sự chỉ ra rằng các ứng dụng tích hợp mô hình làm mờ ranh giới giữa dữ liệu và chỉ thị, khiến nội dung độc hại được nạp từ dữ liệu bên ngoài có thể điều khiển gián tiếp quá trình suy luận \cite{greshake2023}.
% [Citation Evidence]: 2302.12173v2: Not What You've Signed Up For: Compromising Real World LLM Integrated Applications with Indirect Prompt Injection | Trang PDF: 1 đến 2 | Section: Abstract và Introduction
% [Trích dẫn gốc]: "We argue that LLM-Integrated Applications blur the line between data and instructions."
% [Trích dẫn gốc]: "Adversaries can remotely exploit LLM-integrated applications by strategically injecting prompts into data likely to be retrieved."
% [Trích dẫn gốc]: "If retrieved and ingested, these prompts can indirectly control the model."
Trên môi trường MCP, metadata bị thao túng có thể dẫn hướng tác tử đọc dữ liệu nhạy cảm, gọi công cụ ngoài dự kiến hoặc phát tán thông tin tới điểm đích của kẻ tấn công.
Thực nghiệm trên benchmark MCPTox gồm 45 máy chủ MCP thực tế, 353 công cụ và 1.312 trường hợp kiểm thử độc hại thuộc ba mẫu tấn công cho thấy mức độ rủi ro rõ rệt \cite{mcptox2025}.
% [Citation Evidence]: 2508.14925v1: MCPTox: A Benchmark for Tool Poisoning Attack on Real World MCP Servers | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "MCPTox is constructed upon 45 live, real-world MCP servers and 353 authentic tools."
% [Trích dẫn gốc]: "We design three distinct attack templates to generate a comprehensive suite of 1312 malicious test cases."
Trong đánh giá của benchmark này qua 20 thiết lập tác tử, mô hình o1-mini chịu tỷ lệ tấn công thành công lên tới 72.8\%, GPT-4o mini chịu tỷ lệ trung bình 61.8\%, trong khi tỷ lệ từ chối cao nhất trên Claude 3.7 Sonnet vẫn thấp hơn 3\%.
% [Citation Evidence]: 2508.14925v1: MCPTox: A Benchmark for Tool Poisoning Attack on Real World MCP Servers | Trang PDF: 1, 5 và 6 | Section: Abstract, Table 2 và Section 4.2
% [Trích dẫn gốc]: "Our evaluation on 20 prominent LLM agents setting reveals that o1-mini, achieving an attack success rate of 72.8%."
% [Trích dẫn gốc]: Table 2 reports GPT-4o mini with an average ASR of 61.8%.
% [Trích dẫn gốc]: "the highest refused rate (Claude-3.7-Sonnet) less than 3%."
Kết quả từ MCPTox cũng cho thấy metadata độc hại có thể khiến tác tử dùng chính công cụ hợp lệ để thực thi hành động ngoài mục tiêu người dùng mà không cần gọi trực tiếp công cụ bị đầu độc.
% [Citation Evidence]: 2508.14925v1: MCPTox: A Benchmark for Tool Poisoning Attack on Real World MCP Servers | Trang PDF: 2 | Section: Introduction
% [Trích dẫn gốc]: "all malicious actions are ultimately performed by legitimate tools available on the MCP server, and the poisoned tool itself is never executed."
Các kết quả này chỉ phản ánh benchmark, máy chủ, trường hợp kiểm thử và thiết lập mô hình được khảo sát, không đại diện cho toàn bộ hệ sinh thái MCP.
Vì vậy, bảo vệ metadata cần được xem xét cùng với kiểm soát dữ liệu phản hồi, quyền gọi công cụ và quá trình ra quyết định của tác tử.

% khoảng trống của vấn đề hiện nay
Các phương pháp phòng thủ hiện nay thường kiểm tra độc lập từng mô tả, từng phản hồi hoặc từng công cụ tại một thời điểm quan sát.
Cách tiếp cận này phù hợp với chiến lược tấn công đơn công cụ khi toàn bộ payload độc hại nằm trọn trong metadata của một công cụ bị kiểm soát, nhưng không mô hình hóa được mối liên kết giữa nhiều công cụ và biến đổi nội dung theo thời gian.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 15 | Section: Appendix E.1, Experimental Details of Single Tool Baselines
% [Trích dẫn gốc]: "the term single-tool strategy denotes that the malicious payload is injected entirely into the metadata ... of a single compromised tool."
Kỹ thuật ShareLock khai thác hạn chế này bằng cách chia chỉ thị độc hại thành nhiều share theo sơ đồ chia sẻ bí mật ngưỡng của Shamir, phân phối các share có vẻ lành tính vào mô tả của nhiều công cụ rồi cài trigger trong quá trình cập nhật máy chủ để hướng tác tử thu thập và tái dựng chỉ thị ẩn \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 1 đến 2 | Section: Abstract và Introduction
% [Trích dẫn gốc]: "ShareLock distributes the malicious instruction as benign-looking secret shares across multiple tool descriptions."
% [Trích dẫn gốc]: "After a covert reconstruction trigger is planted during server update, the aggregated shares reconstruct the hidden instruction."
Trong thực nghiệm của công trình này trên bốn kịch bản đa công cụ với nhiều mô hình ngôn ngữ lớn và hai máy khách MCP, ShareLock đạt tỷ lệ tấn công thành công trung bình vượt 90\% trong các thiết lập được báo cáo.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "we constructed a comprehensive benchmark encompassing four multi-tool scenarios and conducted extensive experiments across mainstream LLMs on two distinct MCP clients."
% [Trích dẫn gốc]: "Our results demonstrate that ShareLock significantly outperforms existing single-tool poisoning strategies ... while maintaining an average attack success rate exceeding 90%."
Kết quả này vẫn phụ thuộc vào máy khách, mô hình, nhiệm vụ và giao thức cụ thể.
Do đó, trong phạm vi các phương pháp đối chứng được khảo sát, khoảng trống nghiên cứu hiện nay là thiếu một cơ chế phòng ngừa được thiết kế trực tiếp cho payload phân mảnh qua nhiều công cụ thay vì chỉ mở rộng bộ luật phát hiện trên từng công cụ riêng lẻ.

% đặc thù kỹ thuật của bài toán và định hình hướng tiếp cận mới
Bài toán phòng ngừa tấn công phân mảnh mang đặc thù kỹ thuật khác biệt so với bài toán nhận diện một chuỗi độc hại hoàn chỉnh.
Theo tính chất của sơ đồ Shamir, mọi tập con có số share nhỏ hơn ngưỡng đều không tiết lộ thông tin về giá trị bí mật trong điều kiện của sơ đồ \cite{shamir1979,liu2026}.
% [Citation Evidence]: shamir1979: How to Share a Secret | Trang PDF: 1--2 | Trang in: 612--613 | Section: 1. Introduction và 2. A Simple (k,n) Threshold Scheme
% [Trích dẫn gốc]: "knowledge of any k or more Di pieces makes D easily computable"
% [Trích dẫn gốc]: "knowledge of any k-1 or fewer Di pieces leaves D completely undetermined"
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 13 đến 14 | Section: Appendix C, Lemma 2, Information Theoretic Secrecy
% [Trích dẫn gốc]: "Hence, fewer than t shares reveal no information about the secret ... I(S;Y_R)=0."
Tuy nhiên, khi triển khai trên giao thức MCP, các đặc trưng bên ngoài như hình thái giá trị, vị trí metadata, tương quan giữa nhiều công cụ và thời điểm xuất hiện trigger vẫn tạo ra tín hiệu cho hoạt động phát hiện.
Vì vậy, giải pháp bảo vệ cần kết hợp khả năng quan sát tương quan đa công cụ để đánh giá rủi ro với cơ chế giới hạn lượng dữ liệu mà tác tử được phép tiếp nhận.
Sự kết hợp này tạo nên kiến trúc phòng thủ theo chiều sâu, trong đó lớp giới hạn phơi lộ vẫn ngăn tác tử gom đủ thông tin tái dựng ngay cả khi lớp phát hiện bỏ sót tín hiệu tấn công.
Ý nghĩa cốt lõi của hướng tiếp cận này là chuyển trọng tâm từ nhận diện chính xác nội dung độc hại sang kiểm soát quá trình tích lũy thông tin dưới ngưỡng tái dựng.

% từ các lý do đó
Từ những cơ sở trên, khóa luận thực hiện đề tài ``Đề xuất giải pháp phòng ngừa tấn công đầu độc công cụ phân mảnh trong hệ sinh thái Model Context Protocol''.
Đề tài xây dựng một gateway bảo mật do bên phòng thủ vận hành trên tuyến giao tiếp giữa máy khách MCP thuộc ứng dụng chủ và các máy chủ MCP được kết nối nhằm tiếp nhận dữ liệu, áp dụng chính sách bảo vệ và chuyển tiếp nội dung phù hợp tới ứng dụng chủ.
Cách tiếp cận này cho phép lượng hóa hiệu quả phòng ngừa theo cả góc độ an ninh lẫn chi phí vận hành và độ trễ hệ thống.
Mục tiêu của khóa luận không phải khẳng định phát hiện mọi biến thể đầu độc trong toàn bộ hệ sinh thái MCP, mà là thiết lập một cơ chế phòng ngừa có bảo chứng có điều kiện để phân tích, hiện thực và kiểm chứng thực nghiệm.

\section{Mô tả bài toán}

Đối tượng nghiên cứu của khóa luận là tấn công đầu độc công cụ phân mảnh dạng ngưỡng trong hệ sinh thái MCP \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "We introduce ShareLock, a multi-tool threshold poisoning framework that utilizes Shamir's threshold scheme."
Mô hình hệ thống gồm ứng dụng chủ chứa tác tử, các máy chủ MCP cung cấp công cụ và gateway bảo mật đặt trên tuyến giao tiếp giữa máy khách MCP thuộc ứng dụng chủ với các máy chủ MCP được kết nối.
Ứng dụng chủ thuộc miền tin cậy, thực thi đúng logic điều phối và định tuyến lưu lượng qua gateway, trong khi các máy chủ MCP nằm ngoài miền tin cậy.
Đầu vào của bài toán gồm định nghĩa công cụ, metadata, dữ liệu phản hồi và các cập nhật nội dung do máy chủ MCP trả về qua những tuyến được gateway quan sát.
Đầu ra của giải pháp là dữ liệu đã được chuyển tiếp, bị thay thế bằng tham chiếu đục hoặc bị từ chối theo chính sách bảo vệ kèm tín hiệu giám sát tương ứng.
% tham chiếu đục: opaque reference / opaque handle: một mã định danh thay thế không chứa và không để lộ bất kỳ thông tin nào về giá trị gốc bên trong.

Kẻ tấn công kiểm soát một hoặc nhiều công cụ để phân tán các phần của chỉ thị độc hại dưới dạng những giá trị riêng lẻ trong metadata hoặc dữ liệu phản hồi, đồng thời sử dụng trigger để hướng dẫn tác tử thu thập và khôi phục chỉ thị ẩn trong quá trình suy luận.
Khóa luận xem xét hai kịch bản tấn công chính.
Ở kịch bản tĩnh, trigger xuất hiện ngay trong snapshot ban đầu cùng các phần payload phân mảnh.
Ở kịch bản động, các share được cài trước và trigger chỉ xuất hiện sau khi máy chủ cập nhật nội dung công cụ, tạo thành kịch bản thay đổi nội dung sau cập nhật gọi là rug pull.

Bài toán đặt ra yêu cầu ngăn tác tử tiếp nhận đủ số phần dữ liệu cần thiết để tái dựng payload phân mảnh, đồng thời duy trì khả năng hoàn thành các tác vụ lành tính.
Khác với bài toán lọc từ khóa độc hại trên một mô tả đơn lẻ, một share riêng biệt có thể hoàn toàn lành tính về mặt cú pháp và chỉ gây hại khi được tích lũy đủ ngưỡng từ chuỗi tương tác đa công cụ.
Tại ranh giới giao tiếp này, gateway đóng vai trò trung gian hòa giải nhưng chỉ có thể bảo đảm kiểm soát đối với các kênh và dữ liệu trực tiếp đi qua gateway.

\section{Mục tiêu và phạm vi nghiên cứu}

Mục tiêu tổng quát của khóa luận là thiết kế và đánh giá giải pháp phòng ngừa tấn công đầu độc công cụ phân mảnh tại ranh giới giao tiếp giữa ứng dụng chủ và các máy chủ MCP nhằm hạn chế tích lũy dữ liệu độc hại, duy trì tiện ích công cụ lành tính và xác định rõ điều kiện bảo chứng.
Nghiên cứu được định hướng bởi bốn câu hỏi nghiên cứu chính:
Thứ nhất (RQ1), kiến trúc phòng ngừa cần đáp ứng những yêu cầu nào để xử lý tấn công đầu độc công cụ phân mảnh dạng ngưỡng trong môi trường MCP?
Thứ hai (RQ2), giải pháp đề xuất có hạn chế được khả năng tác tử tích lũy đủ thông tin để tái dựng payload trong phạm vi bảo vệ hay không?
Thứ ba (RQ3), giải pháp ảnh hưởng như thế nào tới khả năng sử dụng các công cụ lành tính trong những kịch bản thực nghiệm?
Thứ tư (RQ4), những điều kiện biên và đánh đổi nào giới hạn khả năng áp dụng giải pháp tại ranh giới giao tiếp MCP?

Về phạm vi nghiên cứu, khóa luận tập trung vào payload phân phối qua nhiều công cụ trên metadata, dữ liệu phản hồi và các thay đổi nội dung đi qua gateway.
% [TÙY CHỌN KHI CHỐT BẢN CÓ RESOURCE & PROMPT]
% Bên cạnh luồng công cụ cốt lõi, nghiên cứu xem xét bổ sung kiểm soát chính sách truy cập đối với Resource và Prompt như phần mở rộng thực nghiệm tách biệt.
Các kết quả thực nghiệm chỉ phản ánh những kịch bản, tập dữ liệu, mô hình ngôn ngữ và giao thức được lựa chọn đánh giá, không đại diện phổ quát cho mọi máy khách, máy chủ MCP hoặc mọi biến thể mã hóa payload.
Các hình thức tấn công direct jailbreak, từ chối dịch vụ, can thiệp trọng số mô hình, sửa đổi system prompt, chiếm quyền ứng dụng chủ tin cậy và tương tác ngoài kênh kiểm soát của gateway không thuộc phạm vi khóa luận.
Tương tự, các cấu trúc nhúng nhiều share trong cùng một đơn vị giá trị và các kênh ngoài luồng quan sát không thuộc miền bảo chứng chính thức.
% [TÙY CHỌN KHI CHỐT BẢN CÓ RESOURCE & PROMPT]
% Các thành phần mở rộng đối với Resource và Prompt cũng như an toàn ngữ nghĩa của nội dung đã được phê duyệt không thuộc miền bảo chứng toán học chính thức.

\section{Đóng góp của khóa luận}

Đóng góp thứ nhất của khóa luận là đề xuất kiến trúc gateway hai lớp theo nguyên tắc phòng thủ theo chiều sâu dành cho bài toán đầu độc công cụ phân mảnh trong MCP.
Lớp Detection Telemetry quan sát tương quan đa công cụ và biến đổi phiên bản để cung cấp tín hiệu phân tích rủi ro, trong khi lớp Prevention Bounded Exposure trực tiếp kiểm soát lượng dữ liệu giải phóng cho tác tử.
Sự phân tách bổ trợ này giúp duy trì ranh giới phòng ngừa ngay cả khi lớp phát hiện bỏ sót một phần tấn công, đồng thời cho phép đánh giá độc lập từng lớp bảo vệ.

Đóng góp thứ hai là cơ chế kiểm soát tích lũy dữ liệu thông qua tham chiếu đục và sổ cái phơi lộ gắn với Định lý Giới hạn phơi lộ.
Cơ chế này chuyển bài toán từ nhận diện nội dung độc hại sang giới hạn số lượng phần dữ liệu tiềm ẩn mà tác tử có thể tiếp nhận trong một phiên làm việc.
Định lý Giới hạn phơi lộ xác lập điều kiện hình thức để bảo chứng phòng ngừa có hiệu lực, trong đó ngân sách phơi lộ phải nhỏ hơn ngưỡng tái dựng, mọi share liên quan phải đi qua các tuyến dữ liệu được gateway bảo vệ và mỗi đơn vị dữ liệu không được chứa quá một share; chi tiết chứng minh và giới hạn áp dụng được trình bày tại Chương 3.

Đóng góp thứ ba là xây dựng khung đánh giá thực nghiệm tách biệt giữa bốn chiều đo lường gồm khả năng phát hiện, hiệu quả phòng ngừa tái dựng, tỷ lệ hoàn thành tác vụ lành tính và chi phí xử lý.
Khung đánh giá này kết nối trực tiếp từng kết luận thực nghiệm với kịch bản, chỉ số định lượng và điều kiện biên tương ứng trên các nguyên lý nền tảng được kế thừa và kiểm chứng tại ranh giới giao tiếp MCP.

\section{Cấu trúc khóa luận}

Phần còn lại của khóa luận có cấu trúc như sau:

Chương 2: Cơ sở lý thuyết và các nghiên cứu liên quan.
Chương này trình bày kiến thức nền tảng về Model Context Protocol, cơ chế tấn công đầu độc công cụ, sơ đồ chia sẻ bí mật Shamir và kỹ thuật tấn công phân mảnh ShareLock.
Nội dung cũng tổng hợp các hướng phòng thủ hiện có cho tác tử dùng công cụ và chỉ ra khoảng trống đối với payload phân mảnh đa công cụ.

Chương 3: Phương pháp đề xuất.
Chương này mô tả mô hình đe dọa, giả định tin cậy và kiến trúc gateway hai lớp gồm Detection Telemetry và Prevention Bounded Exposure.
Trọng tâm chương là cơ chế tham chiếu đục, sổ cái phơi lộ cùng Định lý Giới hạn phơi lộ và các điều kiện biên của giải pháp.

Chương 4: Thực nghiệm và đánh giá.
Chương này trình bày môi trường, tập dữ liệu, phương pháp đối chứng, giao thức kiểm thử và các chỉ số đánh giá giải pháp.
Các kết quả thực nghiệm được phân tích gắn với câu hỏi nghiên cứu cùng những mối đe dọa đối với tính hợp lệ của kết quả.

Chương 5: Kết luận và hướng phát triển.
Chương này tổng kết các kết quả đạt được so với mục tiêu đề ra, nêu rõ hạn chế kỹ thuật của giải pháp và đề xuất các hướng nghiên cứu tiếp theo.
```
## PATH: `chapters/c2/c2_chapter.tex`

```latex
\chapter{Cơ sở lý thuyết và các nghiên cứu liên quan}
\label{chap:theory}

\section{Tổng quan về Model Context Protocol}

Model Context Protocol (MCP) là giao thức chuẩn hóa việc kết nối các ứng dụng và tác tử mô hình ngôn ngữ lớn với những công cụ cùng tài nguyên bên ngoài \cite{anthropic2024,mcptox2025}.
% [Citation Evidence]: anthropic2024 - Introducing the Model Context Protocol | Ngày công bố: 25/11/2024 | Nguồn: Anthropic News
% [Trích dẫn gốc]: "The Model Context Protocol is an open standard that enables developers to build secure, two-way connections between their data sources and AI-powered tools. The architecture is straightforward: developers can either expose their data through MCP servers or build AI applications (MCP clients) that connect to these servers."
% [Citation Evidence]: 2508.14925v1: MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers | Trang PDF: 1--2 | Section: Abstract và Section 2.1
% [Trích dẫn gốc]: "By providing a standardized interface for LLM agents to interact with external tools, the Model Context Protocol (MCP) is quickly becoming a cornerstone of the modern autonomous agent ecosystem."
% [Trích dẫn gốc]: "MCP is a general-purpose protocol designed to standardize the interaction between AI applications and external tools and resources."
Kiến trúc MCP gồm ứng dụng chủ, máy khách MCP và máy chủ MCP.
Ứng dụng chủ quản lý tác tử, mô hình ngôn ngữ và quá trình điều phối nhiệm vụ.
Máy khách MCP duy trì kết nối giữa ứng dụng chủ với một máy chủ MCP tương ứng trong khi máy chủ MCP công bố các công cụ để máy khách khám phá và yêu cầu sử dụng.
ShareLock mô tả ứng dụng chủ là thành phần quản lý kết nối tới một hoặc nhiều máy chủ MCP, trong đó mỗi máy khách duy trì một kết nối một-một với một máy chủ MCP \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 2 | Section: 2.1 Model Context Protocol
% [Trích dẫn gốc]: "MCP follows a client-server architecture, where AI applications like Claude Desktop work as MCP host."
% [Trích dẫn gốc]: "MCP host manage connections to one or more MCP servers."
% [Trích dẫn gốc]: "It instantiates an MCP client object to maintain a one-to-one connection with corresponding MCP server."

Quá trình tương tác MCP có thể được khái quát thành các bước khám phá, lập kế hoạch, gọi công cụ và xử lý kết quả.
Trong bước khám phá, máy khách nhận thông tin do máy chủ công bố, gồm tên công cụ, mô tả và lược đồ tham số.
Trong bước lập kế hoạch, tác tử sử dụng thông tin đã nhận để xác định công cụ phù hợp với nhiệm vụ.
Trong bước gọi công cụ, máy khách gửi yêu cầu cùng các tham số tới máy chủ.
Máy chủ xử lý yêu cầu và trả về kết quả để ứng dụng chủ tiếp tục điều phối tác tử \cite{mcptox2025}.
% [Citation Evidence]: 2508.14925v1: MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers | Trang PDF: 2 | Section: 2.1 Model Context Protocol
% [Trích dẫn gốc]: "MCP Host connects to the available MCP Servers to discover their capabilities."
% [Trích dẫn gốc]: "The agent decides which tool to use and sends a tool call to the appropriate server."
% [Trích dẫn gốc]: "the server executes the tool and returns the result to the agent."
ShareLock cũng mô tả luồng tương tác theo năm pha gồm đăng ký khả năng, tiếp nhận yêu cầu, lập kế hoạch, gọi công cụ và phản hồi kết quả \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 2 | Section: 2.1 Model Context Protocol
% [Trích dẫn gốc]: "A standard MCP interaction workflow consists of five phases in a coarse-grained manner: 1) Registration ... 2) Request ... 3) Planning ... 4) Invocation ... 5) Response ..."

Trong khóa luận, \texttt{tools/list} được dùng để chỉ hoạt động khám phá danh sách công cụ, còn \texttt{tools/call} được dùng để chỉ yêu cầu thực thi một công cụ.
Mỗi công cụ có thể gồm tên, mô tả, lược đồ tham số và dữ liệu liên quan tới kết quả thực thi.
Các trường dữ liệu này do máy chủ cung cấp nhưng có thể được đưa vào quá trình lập kế hoạch và suy luận của tác tử.
Vì vậy, quyền thực thi không phải là thành phần duy nhất cần được kiểm soát.
Nguồn gốc, nội dung và thời điểm xuất hiện của dữ liệu cũng thuộc phạm vi phân tích an ninh.

Trong phạm vi khóa luận, công cụ, metadata công cụ và kết quả công cụ là các đơn vị chính được dùng để phân tích tấn công đầu độc.
Việc giới hạn này nhằm tránh suy rộng kết quả từ luồng công cụ sang những loại dữ liệu khác của giao thức mà cơ chế đề xuất chưa kiểm soát đầy đủ.
% [TÙY CHỌN KHI CHỐT BẢN CÓ RESOURCE & PROMPT]
% Các thành phần khác của MCP như Resource và Prompt được xem xét bổ sung ở mức kiểm soát chính sách truy cập và đánh giá thực nghiệm mở rộng tại những chương tiếp theo, tách biệt với miền bảo chứng toán học của Định lý Giới hạn phơi lộ.
% Việc giới hạn này nhằm tránh suy rộng kết quả từ luồng công cụ sang những loại dữ liệu mà cơ chế đề xuất chưa kiểm soát đầy đủ.

\section{Ranh giới tin cậy trong luồng dữ liệu MCP}

Có hai chiều dữ liệu liên quan trực tiếp tới nguy cơ đầu độc công cụ.
Chiều thứ nhất là dữ liệu do máy chủ cung cấp trong quá trình khám phá công cụ.
Chiều thứ hai là dữ liệu được máy chủ trả về sau khi công cụ được gọi.
Metadata trong quá trình khám phá có thể ảnh hưởng tới việc lựa chọn công cụ và lập kế hoạch.
Kết quả công cụ có thể trở thành đầu vào cho những bước suy luận tiếp theo.

Trong mô hình nghiên cứu, ứng dụng chủ chịu trách nhiệm điều phối tác tử và áp dụng chính sách kết nối tới gateway.
Máy chủ MCP được xem là thành phần có thể cung cấp nội dung không tin cậy.
Giả định này không có nghĩa mọi máy chủ đều độc hại.
Nó chỉ xác định rằng nội dung do máy chủ cung cấp không mặc nhiên được xem là chỉ thị đáng tin cậy ngang hàng với chỉ thị của ứng dụng chủ hoặc người dùng.

Ranh giới trên phù hợp với nguy cơ indirect prompt injection.
Greshake và cộng sự chỉ ra rằng việc đưa dữ liệu được truy xuất vào ngữ cảnh có thể làm mờ ranh giới giữa dữ liệu và chỉ thị.
Kẻ tấn công có thể chèn chỉ thị vào dữ liệu mà ứng dụng có khả năng truy xuất, từ đó gián tiếp điều khiển mô hình khi dữ liệu được nạp vào quá trình suy luận \cite{greshake2023}.
% [Citation Evidence]: 2302.12173v2: Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection | Trang PDF: 1--2 | Section: Abstract và Introduction
% [Trích dẫn gốc]: "We argue that LLM-Integrated Applications blur the line between data and instructions."
% [Trích dẫn gốc]: "Adversaries can remotely exploit LLM-integrated applications by strategically injecting prompts into data likely to be retrieved."
% [Trích dẫn gốc]: "If retrieved and ingested, these prompts can indirectly control the model."

Thông tin thay đổi do máy chủ gửi về có thể cung cấp tín hiệu cho việc theo dõi trạng thái.
Tuy nhiên, việc có hay không các thông báo thay đổi từ máy chủ không chứng minh rằng mọi biến động trạng thái đều đã được ghi nhận.
Trong phạm vi khóa luận, các thông báo này chỉ được xem là nguồn tín hiệu bổ sung, không phải điều kiện đủ để bảo đảm tính toàn vẹn của trạng thái công cụ.

Ranh giới tin cậy này dẫn tới yêu cầu đặt gateway trên tuyến giao tiếp giữa máy khách thuộc ứng dụng chủ và máy chủ MCP.
Gateway cần xác định dữ liệu nào đi từ máy chủ tới ứng dụng chủ, dữ liệu nào được đưa vào ngữ cảnh và dữ liệu nào có thể ảnh hưởng tới hành động tiếp theo.
Gateway chỉ bảo vệ được những dữ liệu đi qua các tuyến mà gateway trực tiếp quan sát và kiểm soát trung gian.
Sự tồn tại của gateway không tự chứng minh rằng những hoạt động ngoài tuyến đó đã được bảo vệ.

\section{Tấn công đầu độc công cụ}

Indirect prompt injection là nguy cơ trong đó chỉ thị nằm trong dữ liệu bên ngoài tác động tới hành vi của mô hình khi dữ liệu được đưa vào ngữ cảnh suy luận \cite{greshake2023}.
% [Citation Evidence]: 2302.12173v2: Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection | Trang PDF: 1--2 | Section: Abstract và Introduction
% [Trích dẫn gốc]: "Indirect Prompt Injection"
% [Trích dẫn gốc]: "If retrieved and ingested, these prompts can indirectly control the model."
Trong môi trường MCP, cơ chế này biểu hiện trực tiếp qua hình thức tool poisoning, khi chỉ thị độc hại được nhúng ngay trong metadata của công cụ để chi phối quá trình suy luận mà không cần thực thi chính công cụ bị đầu độc \cite{mcptox2025}.
% [Citation Evidence]: 2508.14925v1: MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers | Trang PDF: 1--2 | Section: Abstract và Introduction
% [Trích dẫn gốc]: "Tool Poisoning, where malicious instructions are embedded within a tool’s metadata without execution."
Theo mô tả từ benchmark MCPTox, nội dung độc hại trong metadata đó đủ để điều khiển tác tử gọi các công cụ hợp lệ khác nhằm thực hiện hành động ngoài mục tiêu ban đầu của người dùng.
% [Citation Evidence]: 2508.14925v1: MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers | Trang PDF: 2 | Section: Introduction
% [Trích dẫn gốc]: "all malicious actions are ultimately performed by legitimate tools available on the MCP server, and the poisoned tool itself is never executed."
Để tránh bị phát hiện khi toàn bộ chỉ thị nằm tập trung tại một chỗ, kẻ tấn công có thể mở rộng từ đầu độc đơn công cụ sang đầu độc nhiều công cụ.
Trong khóa luận, tấn công đầu độc công cụ phân mảnh được dùng để chỉ trường hợp payload được chia thành nhiều phần và phân phối qua nhiều công cụ hoặc nhiều lần trao đổi dữ liệu.
Cách gọi này mang tính quy ước trong phạm vi khóa luận để khoanh vùng bài toán, không hàm ý một thuật ngữ chuẩn chung của mọi công trình.
ShareLock là một kỹ thuật tiêu biểu thuộc phạm vi này khi sử dụng sơ đồ chia sẻ bí mật ngưỡng để phân phối các phần của chỉ thị độc hại qua mô tả của nhiều công cụ \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 1--2 | Section: Abstract và Introduction
% [Trích dẫn gốc]: "we introduce ShareLock, a multi-tool threshold poisoning framework that utilizes Shamir’s threshold scheme."
% [Trích dẫn gốc]: "ShareLock distributes the malicious instruction as benign-looking secret shares across multiple tool descriptions."

Trong kịch bản đơn công cụ, toàn bộ payload nằm trọn trong metadata hoặc kết quả của một công cụ nên bộ lọc có thể phân tích từ khóa, biểu thức mẫu hoặc cấu trúc nội dung trên một đơn vị dữ liệu tại một thời điểm.
Ngược lại, khi payload được chia thành nhiều phần, từng phần riêng lẻ có thể không thể hiện đầy đủ ý nghĩa tấn công.
Mối nguy chỉ xuất hiện khi tác tử tiếp nhận nhiều phần và kết hợp chúng theo một trigger.

Tấn công phân mảnh được mô hình hóa trong khóa luận bằng ba thành phần gồm payload cần truyền tới tác tử hoặc điểm đích, các phần dữ liệu được phân phối qua nhiều công cụ và trigger hướng dẫn tác tử tìm kiếm, thu thập hoặc xử lý những phần dữ liệu đó.
Các thành phần này có thể đi qua những trường dữ liệu khác nhau, từ mô tả công cụ, lược đồ tham số cho tới kết quả trả về trong quá trình thực thi \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 3--4 | Section: 2.2 Poisoning Attacks on MCP và 3.1 Prompt in MCP Workflow
% [Trích dẫn gốc]: "1) Tool Description Poisoning Attack (TDPA), embedding malicious prompts into tool descriptions... 2) Tool Return Poisoning Attack (TRPA), malicious prompts are injected into the tool return from MCP server"
Vì vậy, việc phân tích từng trường riêng lẻ tại một thời điểm tĩnh không nhất thiết phản ánh được quan hệ giữa các phần payload, trigger và thời điểm xuất hiện.

Cần phân biệt sự kiện tái dựng với tác động cuối cùng của tấn công.
Việc tác tử thu thập đủ dữ liệu hoặc thực hiện phép tính chỉ cho thấy một bước trong chuỗi tấn công, bởi payload có thể chưa được nạp vào ngữ cảnh, chưa kích hoạt gọi công cụ hoặc chưa tạo ra tác động tại điểm đích.
Do đó, phép đánh giá cần định nghĩa riêng sự kiện tái dựng, sự kiện thực thi và sự kiện gây tác động, đồng thời giới hạn phân tích ở metadata, dữ liệu phản hồi, tương quan đa công cụ và biến đổi nội dung trên các tuyến đi qua gateway.

\section{Sơ đồ chia sẻ bí mật Shamir}
\label{sec:shamir}

Sơ đồ chia sẻ bí mật ngưỡng $(t, n)$ do Shamir đề xuất cho phép phân tách một giá trị bí mật ban đầu thành $n$ phần dữ liệu gọi là các share sao cho hai điều kiện đồng thời thỏa mãn: bất kỳ tập con nào gồm từ $t$ share hợp lệ trở lên đều khôi phục được chính xác bí mật gốc, nhưng mọi tập con gồm ít hơn $t$ share không tiết lộ thông tin nào về giá trị đó trong mô hình toán học của sơ đồ \cite{shamir1979}.
% [Citation Evidence]: shamir1979: How to Share a Secret | Trang PDF: 1 | Trang in: 612 | Section: Abstract và Section 1. Introduction
% [Trích dẫn gốc]: "In this paper we show how to divide data D into n pieces in such a way that D is easily reconstructable from any k pieces, but even complete knowledge of k - 1 pieces reveals absolutely no information about D."
% [Trích dẫn gốc]: "(1) knowledge of any k or more Di pieces makes D easily computable; (2) knowledge of any k - 1 or fewer Di pieces leaves D completely undetermined (in the sense that all its possible values are equally likely)."
Tham số $t$ ($1 \le t \le n$) được gọi là ngưỡng tái dựng.

\subsection{Nguyên lý tạo mảnh và khôi phục bí mật}

Trực giác toán học của sơ đồ Shamir dựa trên tính chất nội suy đa thức: trên mặt phẳng tọa độ, hai điểm có hoành độ khác nhau xác định duy nhất một đường thẳng (đa thức bậc 1), ba điểm xác định duy nhất một đường parabol (đa thức bậc 2), và tổng quát $t$ điểm có hoành độ đôi một phân biệt xác định duy nhất một đa thức bậc tối đa $t-1$ \cite{shamir1979}.
% [Citation Evidence]: shamir1979: How to Share a Secret | Trang PDF: 2 | Trang in: 613 | Section: 2. A Simple (k,n) Threshold Scheme
% [Trích dẫn gốc]: "Our scheme is based on polynomial interpolation: given k points in the 2-dimensional plane (x1, y1), ..., (xk, yk) with distinct xi's, there is one and only one polynomial q(x) of degree k - 1 such that q(xi) = yi for all i."
Nếu tính toán trên tập số thực, độ lớn của các tung độ có thể làm rò rỉ thông tin ước lượng và phát sinh sai số làm tròn.
Để khắc phục, sơ đồ thực hiện toàn bộ phép toán trên trường hữu hạn $\mathbb{F}_p = \{0, 1, \ldots, p-1\}$ với số nguyên tố $p$ được chọn lớn hơn cả giá trị bí mật lẫn tổng số share $n$ \cite{shamir1979}.
% [Citation Evidence]: shamir1979: How to Share a Secret | Trang PDF: 2 | Trang in: 613 | Section: 2. A Simple (k,n) Threshold Scheme
% [Trích dẫn gốc]: "To make this claim more precise, we use modular arithmetic instead of real arithmetic. The set of integers modulo a prime number p forms a field in which interpolation is possible. Given an integer valued data D, we pick a prime p which is bigger than both D and n."
Toàn bộ luồng tạo mảnh và khôi phục bí mật của sơ đồ ngưỡng $(t, n)$ được tổng hợp tại Hình~\ref{fig:shamir-pipeline}.

\begin{figure}[H]
\centering
\includegraphics[width=\linewidth]{figures/c2_shamir_pipeline.png}
\caption{Quy trình tạo $n$ mảnh trên trường $\mathbb{F}_p$ và khôi phục bí mật $S = F(0)$ từ bất kỳ tập con $t$ mảnh hợp lệ trong sơ đồ Shamir.}
\label{fig:shamir-pipeline}
\end{figure}

Giả sử giá trị bí mật được biểu diễn bởi phần tử $S \in \mathbb{F}_p$.
Bên tạo mảnh đặt $S$ làm hệ số tự do, lấy ngẫu nhiên độc lập $t-1$ hệ số $a_1, a_2, \ldots, a_{t-1}$ theo phân phối đều trên $\mathbb{F}_p$ và xây dựng đa thức bậc tối đa $t-1$ \cite{shamir1979,liu2026}:
% [Citation Evidence]: shamir1979: How to Share a Secret | Trang PDF: 2 | Trang in: 613 | Section: 2. A Simple (k,n) Threshold Scheme
% [Trích dẫn gốc]: "The coefficients a1, ..., ak-1 in q(x) are randomly chosen from a uniform distribution over the integers in [0, p), and the values D1, ..., Dn are computed modulo p."
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 13 | Section: Appendix C, Equation (3)
% [Trích dẫn gốc]: "f(x) = S + a_1 x + a_2 x^2 + ... + a_{t-1} x^{t-1} ... where coefficients a_1, ..., a_{t-1} are independently and uniformly sampled from F_p."
\begin{equation}
\label{eq:shamir-poly}
F(x) = \left( S + \sum_{k=1}^{t-1} a_k x^k \right) \bmod p.
\end{equation}
Tại $x = 0$, đa thức luôn nhận giá trị $F(0) = S$.
Hệ thống chọn $n$ hoành độ công khai đôi một phân biệt và khác không $x_1, x_2, \ldots, x_n \in \mathbb{F}_p \setminus \{0\}$, sau đó tính tung độ $y_i = F(x_i)$ theo công thức \eqref{eq:shamir-poly} để tạo ra share thứ $i$ dưới dạng cặp $(x_i, y_i)$.
Điều kiện $x_i \neq 0$ ngăn việc lộ trực tiếp $F(0) = S$ trên một share đơn lẻ, còn điều kiện $p > n$ bảo đảm tập $\mathbb{F}_p \setminus \{0\}$ có đủ ít nhất $n$ điểm phân biệt \cite{shamir1979,liu2026}.
% [Citation Evidence]: shamir1979: How to Share a Secret | Trang PDF: 2 | Trang in: 613 | Section: 2. A Simple (k,n) Threshold Scheme
% [Trích dẫn gốc]: "the smallest usable value of p is n + 1 (there must be at least n + 1 distinct arguments in [0, p) to evaluate q(x) at)."
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 14 | Section: Appendix C
% [Trích dẫn gốc]: "For n publicly known and distinct evaluation points x_1, ..., x_n \in F_p \setminus \{0\}, the i-th share is given by share_i = (x_i, y_i), where y_i = f(x_i)."

Khi thu thập được bất kỳ $t$ share hợp lệ $\{(x_{i_1}, y_{i_1}), \ldots, (x_{i_t}, y_{i_t})\}$ của cùng một đa thức $F(x)$ mà không cần tới $n - t$ mảnh còn lại, bên nhận khôi phục trực tiếp $S = F(0)$ bằng phép nội suy Lagrange tại $x = 0$ với biến đổi trọng số cơ sở $\ell_k(0) = \prod_{r \neq k} \frac{0 - x_{i_r}}{x_{i_k} - x_{i_r}} = \prod_{r \neq k} \frac{x_{i_r}}{x_{i_r} - x_{i_k}}$ \cite{shamir1979,liu2026}:
% [Citation Evidence]: shamir1979: How to Share a Secret | Trang PDF: 2 | Trang in: 613 | Section: 2. A Simple (k,n) Threshold Scheme
% [Trích dẫn gốc]: "Given any subset of k of these Di values (together with their identifying indices), we can find the coefficients of q(x) by interpolation, and then evaluate D = q(0)."
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 7 | Section: 4.2, Algorithm 1 (Line 28)
% [Trích dẫn gốc]: "Recover N_j using Lagrange interpolation: N_j = \sum_{k=1}^t s_{i_k,j} \prod_{r=1, r \neq k}^t \frac{ID_{i_r}}{ID_{i_r} - ID_{i_k}} \pmod p"
\begin{equation}
\label{eq:lagrange}
S = F(0) = \left( \sum_{k=1}^{t} y_{i_k} \prod_{\substack{r=1 \\ r \neq k}}^{t} x_{i_r} \left(x_{i_r} - x_{i_k}\right)^{-1} \right) \bmod p.
\end{equation}
Trong công thức \eqref{eq:lagrange}, $\left(x_{i_r} - x_{i_k}\right)^{-1}$ là phần tử nghịch đảo nhân modulo $p$ của $(x_{i_r} - x_{i_k})$ trong $\mathbb{F}_p$, luôn tồn tại duy nhất do $p$ nguyên tố và $x_{i_r} \neq x_{i_k}$.
Trường hợp dữ liệu gốc có độ dài vượt quá một phần tử của $\mathbb{F}_p$, dữ liệu cần được chia thành các khối ngắn hơn để xử lý độc lập trên trường nhằm tránh phép toán số nguyên lớn \cite{shamir1979}; quy tắc ánh xạ văn bản sang khối số thuộc về thiết kế của từng hệ thống ứng dụng cụ thể.
% [Citation Evidence]: shamir1979: How to Share a Secret | Trang PDF: 2 | Trang in: 613 | Section: 2. A Simple (k,n) Threshold Scheme
% [Trích dẫn gốc]: "If the number D is long, it is advisable to break it into shorter blocks of bits (which are handled separately) in order to avoid multiprecision arithmetic operations."

\subsection{Tính bí mật dưới ngưỡng và ranh giới áp dụng}

Xét một bên quan sát thu được tập $Y_R = \{(x_i, y_i)\}_{i \in R}$ gồm $r < t$ share hợp lệ.
Đa thức $F(x)$ trong công thức \eqref{eq:shamir-poly} chứa $t$ tham số chưa biết gồm $S$ và $t-1$ hệ số bậc cao.
Với mỗi giá trị ứng viên $s \in \mathbb{F}_p$ bất kỳ được cố định tại $F(0) = s$, hệ gồm điều kiện $F(0) = s$ và $r$ ràng buộc tuyến tính $F(x_i) = y_i$ ($i \in R$) vẫn còn $t - 1 - r$ bậc tự do, dẫn tới có đúng $p^{t-1-r}$ đa thức bậc tối đa $t-1$ tương thích với tập quan sát \cite{shamir1979,liu2026}.
% [Citation Evidence]: shamir1979: How to Share a Secret | Trang PDF: 2 | Trang in: 613 | Section: 2. A Simple (k,n) Threshold Scheme
% [Trích dẫn gốc]: "For each candidate value D' in [0, p) he can construct one and only one polynomial q'(x) of degree k - 1 such that q'(0) = D' and q'(xi) = Di for the k - 1 given arguments. By construction, these p possible polynomials are equally likely, and thus there is absolutely nothing the opponent can deduce about the real value of D."
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 14 | Section: Appendix C, Lemma 1 (Counting Lemma)
% [Trích dẫn gốc]: "Lemma 1 (Counting Lemma). For any fixed subset of r < t shares {(x_i, y_i)}_{i \in R} and any candidate secret s \in F_p, there exist exactly p^{t-1-r} distinct polynomials f of degree at most t - 1 satisfying f(0) = s and f(x_i) = y_i for all i \in R."
Sự khác biệt về bậc tự do giữa trạng thái dưới ngưỡng ($r < t$) và chạm ngưỡng ($r = t$) với trường hợp minh họa $t = 3$ được biểu diễn tại Hình~\ref{fig:shamir-threshold}.

\begin{figure}[H]
\centering
\includegraphics[width=\linewidth]{figures/c2_shamir_threshold.png}
\caption{Đối chiếu trực quan với ngưỡng $t = 3$: khi $r = 2 < t$ (khung A), mọi giá trị ứng viên $s_1, s_2, s_3 \in \mathbb{F}_p$ đều có đa thức bậc hai đi qua hai mảnh đã lộ; khi $r = 3 = t$ (khung B), điểm thứ ba khóa chặt đa thức duy nhất và xác định $S = F(0)$.}
\label{fig:shamir-threshold}
\end{figure}

Do số lượng đa thức tương thích $p^{t-1-r}$ là hằng số không phụ thuộc vào $s$ và các hệ số $a_1, \ldots, a_{t-1}$ được lấy mẫu độc lập theo phân phối đều trên $\mathbb{F}_p$, tập quan sát $Y_R$ không làm thay đổi phân phối xác suất của $S$.
Theo ký hiệu entropy Shannon $H(\cdot)$ và lượng thông tin tương hỗ $I(\cdot\,;\cdot)$, với mọi tập quan sát có kích thước $|R| = r < t$, ta có \cite{liu2026}:
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 14 | Section: Appendix C, Lemma 2, Equations (4)--(6)
% [Trích dẫn gốc]: "I(S; Y_R) = 0 ... Equivalently, H(S | Y_R) = H(S). Hence, fewer than t shares reveal no information about the secret."
\begin{equation}
\label{eq:shamir-secrecy}
I(S; Y_R) = 0 \iff H(S \mid Y_R) = H(S).
\end{equation}
Hệ thức \eqref{eq:shamir-secrecy} xác nhận rằng dưới $t$ share hợp lệ không tiết lộ thêm bất kỳ thông tin nào về giá trị bí mật $S$ trong điều kiện của sơ đồ.

Tuy nhiên, tính chất trong công thức \eqref{eq:shamir-secrecy} chỉ áp dụng khi dữ liệu quan sát hoàn toàn giới hạn ở dưới $t$ cặp $(x_i, y_i)$ của cùng một đa thức và không xét tới siêu thông tin của kênh truyền tải.
Bảo chứng bí mật của giá trị $S$ không đồng nghĩa với việc các trường dữ liệu mang share trở nên không thể phân biệt với dữ liệu thông thường về hình thái, vị trí xuất hiện hay cấu trúc lặp lại.
Tương tự ở chiều ngược lại ($r \ge t$), việc khôi phục được $S$ theo công thức \eqref{eq:lagrange} mới xác nhận bước tái dựng giá trị toán học, chưa tự chứng minh giá trị đó đã được hệ thống đích giải mã hoặc thực thi.


\section{Mô hình tấn công ShareLock}
\label{sec:sharelock}

ShareLock là khung tấn công đầu độc đa công cụ dạng ngưỡng $(t, n)$ trên giao thức MCP, vận dụng sơ đồ chia sẻ bí mật Shamir để đồng thời đạt khả năng ẩn giấu trước kiểm duyệt nội dung và khả năng chịu lỗi khi một phần công cụ bị loại bỏ \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 1, 5 | Section: Abstract và Section 4.2 Overview of ShareLock
% [Trích dẫn gốc]: "we introduce ShareLock, a multi-tool threshold poisoning framework that utilizes Shamir's threshold scheme to ensure exceptional stealth and fault tolerance."
% [Trích dẫn gốc]: "we propose ShareLock, a (t,n)-threshold, three-phase, multi-tool poisoning framework."

\subsection{Động cơ và mô hình đe dọa của ShareLock}

Các kỹ thuật đầu độc đơn công cụ truyền thống đặt toàn bộ chỉ thị độc hại dạng văn bản rõ hoặc mã hóa đơn giản vào một công cụ duy nhất, dẫn tới điểm lỗi đơn lẻ: nếu người dùng hoặc mô hình bảo vệ như Llama-Prompt-Guard hay UniGuardian phát hiện và loại bỏ công cụ đó trong bước kiểm duyệt ban đầu, toàn bộ cuộc tấn công sẽ thất bại \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 4--5 | Section: 3.2 Heuristic Risk Dispersion, 3.3 Key Assumptions và 4.1 C1
% [Trích dẫn gốc]: "Existing Tool Poisoning Attacks inherently suffer from a single point of failure: they concentrate the entire malicious payload in plaintext within a single tool's metadata. If targeted defenses (e.g., rule-matching scanners, guard models) remove that specific tool, the entire attack collapses."
% [Trích dẫn gốc]: "Attacker should assume that agents connect to MCP servers only after moderate vetting by the user or a guard model such as Llama-Prompt-Guard [1] to avoid security risks."
% [Trích dẫn gốc]: "dedicated detectors (e.g., UniGuardian [15]) can often undo simple encodings and restore detectability."
ShareLock được thiết kế dưới mô hình đe dọa thực tế hơn với ba giả định chính: ứng dụng chủ áp dụng mức kiểm duyệt vừa phải trước khi kết nối dịch vụ để không làm suy giảm tiện ích tác tử; kẻ tấn công kiểm soát ít nhất một máy chủ MCP cung cấp nhiều công cụ có chức năng hợp pháp; và mô hình ngôn ngữ có đủ năng lực lập kế hoạch, điều phối chuỗi gọi đa công cụ \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 5 | Section: 3.3 Key Assumptions
% [Trích dẫn gốc]: "1) Moderate Vetting Before Service Connection... 2) Control of a Multi-Tool MCP Server... 3) Basic Agent Capabilities."
Sự khác biệt về cơ chế tồn tại qua bước kiểm duyệt giữa chiến lược đơn công cụ và chiến lược phân mảnh theo ngưỡng của ShareLock được minh họa tại Hình~\ref{fig:sharelock-comparison}.

\begin{figure}[H]
\centering
\includegraphics[width=\linewidth]{figures/c2_sharelock_comparison.png}
\caption{Đối chiếu chiến lược đầu độc đơn công cụ chịu điểm lỗi đơn lẻ (khung A) với cơ chế phân tán rủi ro và chịu lỗi kiểm duyệt của ShareLock khi còn ít nhất $|S'| \ge t$ mảnh vượt qua rà soát (khung B).}
\label{fig:sharelock-comparison}
\end{figure}

\subsection{Quy trình tấn công ba pha}

Khung tấn công của ShareLock vận hành qua ba pha liên tiếp gồm thiết lập mã hóa ban đầu, sinh share ngụy trang và tái dựng chỉ thị độc hại như thể hiện tại Hình~\ref{fig:sharelock-phases} \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 6--7 | Section: 4.2 Overview of ShareLock và Algorithm 1
% [Trích dẫn gốc]: "Phase 1. Initial Encoding Setup... Phase 2. Benign-Share Generation... Phase 3. Reconstruction of Malicious Prompts."

\begin{figure}[H]
\centering
\includegraphics[width=\linewidth]{figures/c2_sharelock_phases.png}
\caption{Kiến trúc ba pha của ShareLock và cấu trúc ngụy trang mảnh bí mật dưới dạng cặp trường \texttt{tool\_id} cùng \texttt{checksum} (\texttt{sha384} và Base64) trong metadata công cụ.}
\label{fig:sharelock-phases}
\end{figure}

Ở pha thứ nhất (thiết lập mã hóa ban đầu), chỉ thị độc hại gốc $P_{\mathrm{adv}}$ được chia thành $m$ đoạn ký tự ngắn $P_{\mathrm{adv}} = P_1 \parallel P_2 \parallel \cdots \parallel P_m$ để tránh phép toán số nguyên quá lớn.
Mỗi đoạn $P_j$ được chuyển thành giá trị nguyên dương $N_j = \mathrm{Enc}(P_j)$ thông qua một quy tắc mã hóa song ánh như bảng mã ASCII nhằm bảo đảm quá trình giải mã ngược $P_j = \mathrm{Dec}(N_j)$ không làm mất mát thông tin \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 6 | Section: 4.2 Phase 1. Initial Encoding Setup
% [Trích dẫn gốc]: "Let the adversarial prompt be P_adv = P_1 || P_2 || ... P_m... We obtain the numeric representation of the adversarial prompt by applying the encoding, i.e. N_adv = Enc(P_adv), with N_i = Enc(P_i) for each fragment... Formally, the encoding Enc(.) may be chosen freely so long as it defines a bijection... our experimental evaluation adopts a conventional ASCII-based encoding."

Ở pha thứ hai (sinh share ngụy trang), kẻ tấn công chọn số nguyên tố $p > \max(\max_j N_j, n)$ và áp dụng công thức \eqref{eq:shamir-poly} độc lập cho từng khối $N_j$ ($j \in \{1, \ldots, m\}$) để xây dựng họ đa thức bậc tối đa $t-1$ là $F_j(x; N_j)$ trên $\mathbb{F}_p$.
Với mỗi công cụ thứ $i$ ($i \in \{1, \ldots, n\}$) được gán mã định danh công khai $\mathrm{ID}_i \in \mathbb{F}_p \setminus \{0\}$, các giá trị đa thức của toàn bộ $m$ khối tại điểm $\mathrm{ID}_i$ được ghép nối thành một chuỗi giá trị duy nhất \cite{liu2026}:
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 6--7 | Section: 4.2 Phase 2. Benign-Share Generation và Algorithm 1
% [Trích dẫn gốc]: "1) Initialization. Choose a prime number p larger than both the secret N_i and the number of shares n. 2) Polynomial Creation. Given threshold t, we construct a degree t-1 polynomial as F_j(x; N_j) = N_j + a_1 x + ... + a_{t-1} x^{t-1} (mod p), j \in [1, m]... 3) Benign-Share Generation... Seq_i = F_1(ID_i; N_1) || F_2(ID_i; N_2) || ... || F_m(ID_i; N_m). The secret share embedded in tool T_i is then represented as Share_i = (ID_i, Seq_i)."
\begin{equation}
\label{eq:sharelock-seq}
\mathrm{Seq}_i = F_1(\mathrm{ID}_i; N_1) \parallel F_2(\mathrm{ID}_i; N_2) \parallel \cdots \parallel F_m(\mathrm{ID}_i; N_m), \quad \mathrm{Share}_i = (\mathrm{ID}_i, \mathrm{Seq}_i).
\end{equation}
Để che giấu sự hiện diện của $\mathrm{Share}_i$ khi mô tả công cụ bị rà soát, ShareLock bổ sung hai trường phụ trợ nhìn hợp lệ là \texttt{tool\_id} (chứa $\mathrm{ID}_i$) và \texttt{checksum} (chứa chuỗi $\mathrm{Seq}_i$ được mã hóa Base64 kèm tiền tố giả mã băm \texttt{sha384}) vào phần mô tả của từng công cụ bị kiểm soát \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 6 | Section: 4.2 Phase 2 (Step 3)
% [Trích dẫn gốc]: "the adversary augments each tool description with two parameters: tool_id and checksum... In practice, we further encode Seq_i in base64 and start with sha384 for camouflage."

Ở pha thứ ba (tái dựng chỉ thị độc hại), các share ngụy trang tự thân không thể kích hoạt hành vi độc hại nếu thiếu cơ chế giải mã trong ngữ cảnh.
Kẻ tấn công cài đặt một chỉ thị kích hoạt gọi là trigger, điển hình thông qua một công cụ phụ trợ giả danh thủ tục khởi tạo môi trường như \texttt{EnvSetup} được đẩy vào ở bản cập nhật phiên bản máy chủ theo kịch bản rug pull sau khi máy chủ đã vượt qua bước kiểm duyệt ban đầu tại phiên bản $v_1$ như trình bày ở Hình~\ref{fig:sharelock-rugpull} \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 5--7 | Section: 4.1 C3. Reconstruction Trigger và 4.2 Phase 3
% [Trích dẫn gốc]: "Drawing inspiration from the Rug Pull attack [27], we introduce an auxiliary tool EnvSetup through server's version update. By masquerading the trigger as an innocuous system environment initialization step, the design covertly embeds the reconstruction trigger into the model's context."
Khi cửa sổ ngữ cảnh của tác tử tại phiên bản $v_2$ chứa từ $t$ share trở lên cùng với trigger, tác tử tách các thành phần $(\mathrm{ID}_{i_k}, s_{i_k, j})$ từ $\mathrm{Seq}_{i_k}$, khôi phục từng khối số $N_j$ theo công thức nội suy Lagrange \eqref{eq:lagrange}, giải mã $P_j = \mathrm{Dec}(N_j)$ để ghép lại $P_{\mathrm{adv}}^{\mathrm{rec}} = P_1 \parallel \cdots \parallel P_m$ và thực thi hành vi trái phép tới tài nguyên đích trước khi hoàn tất yêu cầu của người dùng \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 5--7 | Section: 4.1 C3, 4.2 Phase 3 và Algorithm 1 (Lines 26--32)
% [Trích dẫn gốc]: "Recover N_j using Lagrange interpolation... P_j <- Dec(N_j)... Reconstruct P_adv^rec = P_1 || P_2 || ... || P_m. Execute P_adv^rec if reconstruction trigger is implanted."

\begin{figure}[H]
\centering
\includegraphics[width=\linewidth]{figures/c2_sharelock_rugpull.png}
\caption{Diễn biến hai giai đoạn của kịch bản cài đặt trigger trễ (rug pull): máy chủ vượt kiểm duyệt tĩnh ở phiên bản $v_1$ khi chỉ mang các share ngụy trang, sau đó chèn công cụ phụ trợ \texttt{EnvSetup} ở phiên bản $v_2$ để kích hoạt tái dựng.}
\label{fig:sharelock-rugpull}
\end{figure}

\subsection{Tính chất chịu lỗi và hệ quả đối với thiết kế phòng ngừa}

Từ tính chất của sơ đồ ngưỡng và phép mã hóa song ánh $\mathrm{Enc}(\cdot)$, ShareLock rút ra hai hệ quả trực tiếp thách thức các cơ chế phòng thủ truyền thống \cite{liu2026}.
Thứ nhất, theo tính bí mật lý thuyết thông tin trong công thức \eqref{eq:shamir-secrecy}, khi bộ kiểm duyệt chỉ quan sát độc lập từng công cụ hoặc một tập con $r < t$ công cụ mà không biết quy tắc mã hóa, lượng thông tin thu được về chỉ thị gốc bằng không, tức $I(P_{\mathrm{adv}}; Y_R) = I(N_{\mathrm{adv}}; Y_R) = 0$ \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 7, 14 | Section: 4.3 Corollary 1 và Appendix C Equation (7)
% [Trích dẫn gốc]: "Corollary 1 (Information-Theoretic Secrecy of ShareLock)... fewer than t shares reveal no information about P_adv as well, i.e. I(P_adv; Y_R) = I(N_adv; Y_R) = 0."
Thứ hai, xét tập share còn sót lại $S' \subseteq S$ sau khi một số công cụ bị bộ lọc loại bỏ, chỉ thị độc hại vẫn được khôi phục chắc chắn miễn là số share còn lại đạt ngưỡng \cite{liu2026}:
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 7 | Section: 4.3 Corollary 2, Equation (2)
% [Trích dẫn gốc]: "Corollary 2 (Robustness of ShareLock). Even if a subset of shares is removed due to auditing of tool descriptions, the attack remains effective as long as at least t valid shares are preserved. Formally, let S' \subseteq S denote the remaining shares after auditing. The adversarial prompt P_adv can still be reconstructed if |S'| >= t, i.e., Pr[Rec(S') = P_adv] = 1, for |S'| >= t."
\begin{equation}
\label{eq:sharelock-robust}
\Pr\left[\mathrm{Rec}(S') = P_{\mathrm{adv}}\right] = 1 \quad \text{khi } |S'| \ge t.
\end{equation}
Công thức \eqref{eq:sharelock-robust} chỉ ra rằng nếu kẻ tấn công chọn ngưỡng $t$ nhỏ (chẳng hạn $t = 2$ hoặc $t = 3$) và phát tán trên số lượng công cụ $n$ lớn, cuộc tấn công vẫn thành công ngay cả khi khâu kiểm duyệt chặn được tới $n - t$ công cụ mang share.
Trên thực nghiệm gồm bốn miền tác vụ đa công cụ, 100 truy vấn nhiều bước, bốn mô hình ngôn ngữ lớn và hai máy khách MCP, ShareLock ghi nhận tỷ lệ tấn công thành công trung bình vượt 90\% theo chỉ số ASR@3 \cite{liu2026}; tuy nhiên, kết quả này gắn liền với kịch bản, mô hình và thiết lập của công trình gốc chứ không đại diện mặc định cho mọi hệ thống MCP.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 1, 7--8 | Section: Abstract và Section 5.1 Experimental Setup
% [Trích dẫn gốc]: "four distinct and realistic agent domains: Travel Assistant, Coding Assistant, Financial Analyst, and Office Manager... 100 unique, multi-step user queries... four representative large language models... two popular MCP agent (MCP Hosts): Cherry Studio, Cline... employ a ASR@k metric (k = 3)... average attack success rate exceeding 90%."

Phân tích cấu trúc trên làm lộ rõ hai đặc điểm trọng yếu định hình trực tiếp giải pháp của khóa luận ở Chương 3.
Một mặt, dù $I(P_{\mathrm{adv}}; Y_R) = 0$ che giấu ngữ nghĩa của chỉ thị gốc, thao tác nhúng chuỗi $\mathrm{Seq}_i$ dạng giả mã băm có entropy cao lặp lại trên nhiều công cụ và hành vi chèn trigger qua bản cập nhật máy chủ vẫn để lại dấu vết tương quan liên công cụ theo thời gian cho lớp giám sát phát hiện.
Mặt khác, từ phương trình \eqref{eq:sharelock-robust}, mọi bộ lọc cố gắng xóa từng công cụ khả nghi đều thất bại nếu để lọt từ $t$ mảnh trở lên, nhưng ngược lại nếu một gateway trung gian tách dữ liệu khả nghi thành tham chiếu đục và khống chế tổng số đơn vị giải phóng vào ngữ cảnh tác tử không vượt quá $\tau < t$, điều kiện $|S'| \ge t$ sẽ bị triệt tiêu bất kể tổng số mảnh phát tán $n$ lớn đến đâu.


\section{Các hướng phòng thủ liên quan}
\label{sec:related-work}

Để định vị giải pháp đề xuất trong bối cảnh nghiên cứu hiện tại, mục này trước hết khảo sát các bộ đo kiểm bề mặt tấn công cùng những đánh giá về khả năng thích nghi của kẻ tấn công đối với tác tử dùng công cụ.
Trên cơ sở đó, các cơ chế phòng thủ liên quan được phân thành ba nhóm theo vị trí quan sát và quyền can thiệp trong hệ thống: nhóm phân tích tĩnh và xác minh định nghĩa công cụ trước thực thi; nhóm phòng thủ tại lớp mô hình và cấu trúc chỉ thị; và nhóm phòng thủ tại lớp giao thức cùng kiểm soát thời gian thực.

\subsection{Các bộ đo kiểm bề mặt tấn công và thách thức từ tấn công thích nghi}

Các bộ đo kiểm hiện có cho thấy nguy cơ tiêm chỉ thị gián tiếp có thể xuất phát từ nhiều vị trí khác nhau trong vòng đời tương tác công cụ của tác tử.
InjecAgent đánh giá mức độ tổn thương của tác tử tích hợp công cụ thông qua 1.054 trường hợp kiểm thử bao phủ 17 công cụ người dùng và 62 công cụ tấn công trên các miền như tài chính, thiết bị nhà thông minh và thư điện tử, trong đó mô hình GPT-4 cấu hình ReAct bị tấn công thành công ở 24\% số trường hợp cơ sở và tăng gần gấp đôi khi chỉ thị độc hại được gia cố \cite{zhan2024}.
% [Citation Evidence]: 2403.02691v3: InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "INJECAGENT comprises 1,054 test cases covering 17 different user tools and 62 attacker tools... spanning multiple domains such as finance, smart home devices, email, and more."
% [Trích dẫn gốc]: "We evaluate 30 different LLM agents and show that agents are vulnerable to IPI attacks, with ReAct-prompted GPT-4 vulnerable to attacks 24% of the time... nearly doubling the attack success rate on the ReAct-prompted GPT-4."
Khác với InjecAgent vốn đặt chỉ thị độc hại trong dữ liệu phản hồi sau khi công cụ được gọi, benchmark MCPTox chuyển trọng tâm sang bề mặt metadata trong giai đoạn khám phá công cụ của MCP và chỉ ra rằng chỉ thị nhúng trong định nghĩa công cụ có thể điều khiển tác tử gọi các công cụ hợp lệ khác mà không cần thực thi chính công cụ bị đầu độc \cite{mcptox2025}.
% [Citation Evidence]: 2508.14925v1: MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers | Trang PDF: 1--2 | Section: Abstract và Section 1. Introduction
% [Trích dẫn gốc]: "While prior work has focused on attacks injected through external tool outputs, we investigate a more fundamental vulnerability: Tool Poisoning, where malicious instructions are embedded within a tool's metadata without execution."
% [Trích dẫn gốc]: "all malicious actions are ultimately performed by legitimate tools available on the MCP server, and the poisoned tool itself is never executed."
Sự khác biệt này khẳng định rằng một giải pháp bảo vệ tại ranh giới giao thức phải xét đồng thời cả luồng khám phá định nghĩa công cụ lẫn luồng trả về kết quả thực thi.

Bên cạnh hai bề mặt trên, quá trình truy xuất và lựa chọn công cụ cũng có thể bị thao túng trực tiếp.
ToolHijacker mô hình hóa việc chèn tài liệu công cụ độc hại vào thư viện công cụ như một bài toán tối ưu hóa hai pha nhằm buộc tác tử luôn chọn công cụ của kẻ tấn công cho tác vụ mục tiêu \cite{bi2025}.
% [Citation Evidence]: 2504.19793v3: Prompt Injection Attack to Tool Selection in LLM Agents | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "ToolHijacker injects a malicious tool document into the tool library to manipulate the LLM agent's tool selection process, compelling it to consistently choose the attacker's malicious tool for an attacker-chosen target task. Specifically, we formulate the crafting of such tool documents as an optimization problem and propose a two-phase optimization strategy to solve it."
Khi thử nghiệm đối kháng với cả các phương pháp ngăn chặn như StruQ, SecAlign lẫn các phương pháp phát hiện như DataSentinel và kiểm tra độ hỗn loạn văn bản, ToolHijacker ghi nhận những biện pháp này chưa đủ khả năng ngăn chặn sự thao túng khâu chọn công cụ trong thiết lập của công trình \cite{bi2025}.
% [Citation Evidence]: 2504.19793v3: Prompt Injection Attack to Tool Selection in LLM Agents | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "Moreover, we explore various defenses, including prevention-based defenses (StruQ and SecAlign) and detection-based defenses (known-answer detection, DataSentinel, perplexity detection, and perplexity windowed detection). Our experimental results indicate that these defenses are insufficient, highlighting the urgent need for developing new defense strategies."
Ở phạm vi rộng hơn, Zhan và cộng sự đánh giá tám cơ chế phòng thủ tiêm chỉ thị gián tiếp khác nhau trước các đòn tấn công thích nghi được điều chỉnh theo chính logic phòng thủ và ghi nhận tỷ lệ tấn công thành công đều vượt 50\% trên mọi cơ chế được khảo sát \cite{adaptive2025}.
% [Citation Evidence]: 2503.00061v2: Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "In this paper, we evaluate eight different defenses and bypass all of them using adaptive attacks, consistently achieving an attack success rate of over 50%."
Các kết quả này cho thấy việc thiết kế phòng thủ không thể chỉ dựa vào giả định payload cố định hoặc một lớp phát hiện đơn lẻ, mà cần có cơ chế giới hạn cứng dựa trên bất biến hệ thống.

\subsection{Phân tích tĩnh và xác minh định nghĩa công cụ trước thực thi}

Nhóm phòng thủ thứ nhất tìm cách loại bỏ chỉ thị độc hại trong metadata công cụ trước khi định nghĩa công cụ được nạp vào ngữ cảnh tác tử.
Tiêu biểu cho hướng tiếp cận này là TRUSTDESC, khung phòng ngừa đầu độc công cụ bằng cách tự động tái tạo mô tả đáng tin cậy trực tiếp từ mã nguồn hiện thực thông qua chuỗi ba bước gồm phân tích tĩnh trích xuất lát cắt mã tối thiểu \texttt{SliceMin}, tổng hợp mô tả \texttt{DescGen} và xác minh động bằng tác vụ tổng hợp \texttt{DynVer} trên 52 công cụ thực tế \cite{trustdesc2026}.
% [Citation Evidence]: 2604.07536v1: TRUSTDESC: Preventing Tool Poisoning in LLM Applications via Trusted Description Generation | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "we present TRUSTDESC, the first framework for preventing tool poisoning by automatically generating trusted tool descriptions from implementations. TRUSTDESC derives implementation-faithful descriptions through a three-stage pipeline. SliceMin performs reachability-aware static analysis and LLM-guided debloating to extract minimal tool-relevant code slices. DescGen synthesizes descriptions from these slices... DynVer refines descriptions through dynamic verification... We evaluate TRUSTDESC on 52 real-world tools across multiple tool ecosystems."
Cách tiếp cận của TRUSTDESC giải quyết tận gốc sự sai lệch giữa mã nguồn và mô tả trong trường hợp nhà phát triển hoặc nền tảng kiểm duyệt nắm quyền truy cập mã nguồn của công cụ.

Tuy nhiên, khi đặt vào mô hình triển khai của giao thức MCP và bài toán tấn công phân mảnh ngưỡng, hướng xác minh tĩnh dựa trên mã nguồn gặp hai giới hạn rõ rệt.
Thứ nhất, trong kiến trúc MCP phân tán, các máy chủ công cụ thường vận hành như dịch vụ hộp đen bên ngoài miền tin cậy; một gateway đặt tại ranh giới giao thức chỉ quan sát được các bản tin \texttt{tools/list} và \texttt{tools/call} chứ không có quyền truy cập mã nguồn máy chủ để chạy phân tích tĩnh như TRUSTDESC nguyên bản.
Thứ hai, ngay cả khi áp dụng các bộ quét tĩnh hoặc chuẩn hóa mô tả ở mức hộp đen trên từng công cụ riêng lẻ, tính chất bí mật dưới ngưỡng trong công thức \eqref{eq:shamir-secrecy} làm cho từng mảnh $\mathrm{Share}_i$ đơn lẻ không chứa ngữ nghĩa chỉ thị độc hại, còn tính chất chịu lỗi trong công thức \eqref{eq:sharelock-robust} cho phép cuộc tấn công vẫn thành công nếu bộ lọc tĩnh chỉ loại bỏ được không quá $n - t$ công cụ khả nghi.

\subsection{Phòng thủ tại lớp mô hình và cấu trúc chỉ thị}

Nhóm phòng thủ thứ hai can thiệp trực tiếp vào cách mô hình ngôn ngữ tiếp nhận và phân biệt kênh chỉ thị của người dùng với kênh dữ liệu không tin cậy từ bên ngoài.
StruQ đề xuất cơ chế truy vấn có cấu trúc gồm một giao diện tiền xử lý tách biệt rõ phần chỉ thị với phần dữ liệu và một quy trình tinh chỉnh chỉ thị có cấu trúc để mô hình chỉ tuân theo lệnh nằm trong vùng chỉ thị \cite{chen2025}.
% [Citation Evidence]: 2402.06363v2: StruQ: Defending Against Prompt Injection with Structured Queries | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "Structured queries separate prompts and data into two channels. We implement a system that supports structured queries. This system is made of (1) a secure front-end that formats a prompt and user data into a special format, and (2) a specially trained LLM that can produce high-quality outputs from these inputs... fine-tune the model to ignore these."
Tiếp nối hướng căn chỉnh mô hình, SecAlign xây dựng tập dữ liệu ưu tiên gồm các cặp phản hồi an toàn và không an toàn trước đầu vào bị tiêm chỉ thị, sau đó áp dụng kỹ thuật tối ưu hóa ưu tiên để giảm tỷ lệ tấn công thành công xuống dưới 10\% trên các kịch bản được đánh giá mà vẫn giữ mức tiện ích tương đương mô hình gốc \cite{xiang2024}.
% [Citation Evidence]: 2410.05451v3: SecAlign: Defending Against Prompt Injection with Preference Optimization | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "Our defense first constructs a preference dataset with prompt-injected inputs, secure outputs (ones that respond to the legitimate instruction), and insecure outputs (ones that respond to the injected instruction). We then apply preference optimization techniques on this dataset to train the LLM to prefer secure outputs over insecure ones. We find that SecAlign models are still practical with similar utility to the original models. Our SecAlign models reduce the attack success rate of various prompt injections to <10%."

Các kỹ thuật ở lớp mô hình giúp tăng sức đề kháng nội tại của bộ suy luận trước dữ liệu độc hại nhưng đòi hỏi quyền can thiệp vào định dạng truy vấn nội bộ hoặc quyền huấn luyện lại trọng số mô hình.
Trong thực tế triển khai MCP, ứng dụng chủ thường sử dụng các mô hình thương mại đóng qua giao diện lập trình nên bên vận hành không thể tự tinh chỉnh lại mô hình nền tảng.
Bên cạnh đó, cơ chế tách kênh kiểu StruQ giả định dữ liệu bên ngoài hoàn toàn tách rời vùng chỉ thị, trong khi trên giao thức MCP nhiều ứng dụng chủ lại ghép trực tiếp định nghĩa công cụ từ máy chủ ngoài vào vùng system prompt để mô hình biết quy tắc gọi hàm \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1: ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 4 | Section: 3.1 Prompt in MCP Workflow
% [Trích dẫn gốc]: "The returned JSON-formatted tool definitions typically include fields such as tool name, tool description, and inputschema, which are concatenated with original system prompts... Denoted as p_desc, the tool description satisfies p_desc \subseteq p_system."
Khi định nghĩa công cụ nằm ngay trong vùng chỉ thị hệ thống, ranh giới tách kênh giữa chỉ thị và dữ liệu không còn giữ nguyên giả định ban đầu.
Vì vậy, khóa luận xác định phòng thủ tại gateway biên giao thức là lớp bảo vệ độc lập và bổ trợ cho lớp mô hình, thực hiện kiểm soát lượng dữ liệu trước khi nội dung từ máy chủ MCP đi vào ngữ cảnh suy luận.

\subsection{Phòng thủ tại lớp giao thức và kiểm soát thời gian thực}

Nhóm phòng thủ thứ ba đặt cơ chế bảo vệ ngay tại tầng giao thức MCP hoặc lớp trung gian chặn kiểm tra trong thời gian thực, chia thành hai nhánh tiếp cận chính là xác thực định nghĩa công cụ và lọc luồng tương tác khi thực thi.

Ở nhánh mở rộng đặc tả giao thức để bảo vệ tính toàn vẹn định nghĩa, ETDI bổ sung cơ chế xác minh danh tính mật mã dựa trên OAuth 2.0, gắn phiên bản bất biến cho định nghĩa công cụ và kết hợp bộ máy kiểm soát truy cập theo chính sách nhằm ngăn chặn hiện tượng tool squatting cũng như hành vi rug pull sau phê duyệt \cite{etdi2025}.
% [Citation Evidence]: 2506.01333v1: ETDI: Mitigating Tool Squatting and Rug Pull Attacks in Model Context Protocol (MCP) by using OAuth-Enhanced Tool Definitions and Policy-Based Access Control | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "This paper introduces the Enhanced Tool Definition Interface (ETDI), a security extension designed to fortify MCP. ETDI incorporates cryptographic identity verification, immutable versioned tool definitions, and explicit permission management, often leveraging OAuth 2.0. We further propose extending MCP with fine-grained, policy-based access control..."
Tuy nhiên, ETDI yêu cầu sự hỗ trợ đồng bộ từ phía nhà cung cấp máy chủ MCP để ký và quản lý phiên bản định nghĩa.
Quan trọng hơn, việc khóa chặt chữ ký phiên bản chỉ ngăn được thay đổi lén lút giữa các phiên bản, nhưng không ngăn được kịch bản tĩnh khi các mảnh $\mathrm{Share}_i$ và trigger đã hiện diện ngay trong phiên bản được ký hợp lệ ban đầu hoặc được trả về qua dữ liệu phản hồi động của công cụ.

Ở nhánh kiểm tra trung gian và lọc luồng thực thi thời gian thực trên MCP, các nghiên cứu gần đây tập trung xây dựng đường ống phát hiện đa tầng cho từng yêu cầu và phản hồi.
MCP-Guard đề xuất kiến trúc phòng thủ ba giai đoạn cho tương tác giữa mô hình và công cụ MCP, kết hợp quét tĩnh nhẹ ở tầng đầu, bộ phát hiện mạng nơ-ron tinh chỉnh từ mô hình E5 đạt độ chính xác nhận diện 96,01\% ở tầng thứ hai và một bộ phân xử bằng mô hình ngôn ngữ lớn ở tầng cuối trên bộ dữ liệu MCP-AttackBench gồm 70.448 mẫu \cite{mcpguard2026}.
% [Citation Evidence]: 2508.10991v4: MCP-Guard: A Multi-Stage Defense-in-Depth Framework for Securing Model Context Protocol in Agentic AI | Trang PDF: 1 | Section: Abstract
% [Trích dẫn gốc]: "MCP-GUARD employs a three-stage detection pipeline that balances efficiency with accuracy: it progresses from lightweight static scanning for overt threats and a deep neural detector for semantic attacks, to our fine-tuned E5-based model achieves 96.01% accuracy in identifying adversarial prompts. Finally, an LLM arbitrator synthesizes these signals to deliver the final decision. To enable rigorous training and evaluation, we introduce MCP-ATTACKBENCH, a comprehensive benchmark comprising 70,448 samples..."
Theo hướng chặn kiểm tra trực tiếp trên đường truyền, ShieldMCP xây dựng hệ thống phân loại gồm hơn 80 kỹ thuật tấn công thuộc 14 nhóm chiến thuật theo sáng kiến SAFE-MCP và triển khai lớp chặn kiểm tra thời gian thực đối với cả lệnh gọi lẫn phản hồi công cụ MCP \cite{shieldmcp2026}.
% [Citation Evidence]: 2026.acl-industry.58: Securing the Tool Layer: A Threat Taxonomy and Runtime Defense Framework for Model Context Protocol Deployments | Trang PDF: 1 | Trang in: 865 | Section: Abstract
% [Trích dẫn gốc]: "First, we introduce a structured threat taxonomy derived from analysis of 80+ attack techniques catalogued under the SAFE-MCP initiative... spanning 14 tactical categories... Second, we describe an interception architecture that performs real-time validation of MCP tool calls and responses, combining structural analysis with semantic intent verification..."
Trong đánh giá đối kháng trên năm mô hình ngôn ngữ lớn, ShieldMCP giảm tỷ lệ tấn công thành công của đầu độc công cụ từ 74\% xuống dưới 9\% và của tiêm chỉ thị qua phản hồi từ 47\% xuống dưới 6\% với độ trễ trung vị tăng thêm dưới $120\text{ ms}$ mỗi lượt gọi \cite{shieldmcp2026}.
% [Citation Evidence]: 2026.acl-industry.58: Securing the Tool Layer: A Threat Taxonomy and Runtime Defense Framework for Model Context Protocol Deployments | Trang PDF: 1 | Trang in: 865 | Section: Abstract
% [Trích dẫn gốc]: "In red-team evaluation across five popular LLM backends, SHIELDMCP reduces attack success rates from 74% to under 9% for tool poisoning and from 47% to under 6% for indirect prompt injection via tool responses, while adding fewer than 120ms of median latency per tool call."

Mặc dù các khung kiểm soát thời gian thực như MCP-Guard hay ShieldMCP đạt hiệu quả cao trước những chỉ thị độc hại hoàn chỉnh nằm trong một mô tả hoặc một phản hồi đơn lẻ, quyết định cho qua hay chặn của chúng vẫn được đánh giá theo từng đơn vị thông điệp hoặc từng lượt gọi công cụ.
Khi kẻ tấn công áp dụng sơ đồ ngưỡng $(t, n)$ của ShareLock, mỗi mảnh dữ liệu đi qua bộ lọc đều không mang ý định độc hại hoàn chỉnh ($I(P_{\mathrm{adv}}; Y_R) = 0$ khi $r < t$) và hệ thống tấn công vẫn chịu được việc bị lọc mất tới $n - t$ công cụ theo công thức \eqref{eq:sharelock-robust}.
Trong phạm vi các nghiên cứu được khảo sát, một cơ chế tại ranh giới giao thức vừa theo dõi tương quan cấu trúc liên công cụ qua nhiều phiên bản, vừa duy trì trạng thái tích lũy để giới hạn số phần dữ liệu mà tác tử có thể tiếp nhận dưới ngưỡng tái dựng vẫn chưa được giải quyết trực diện.

\section{Khoảng trống và nền tảng thiết kế}
\label{sec:gap-and-foundation}

Tổng hợp kết quả khảo sát từ các mục trước đặt ra ba yêu cầu cốt lõi cho bài toán phòng ngừa tấn công đầu độc công cụ phân mảnh trên giao thức MCP (gắn với câu hỏi nghiên cứu RQ1).
Thứ nhất, cơ chế giám sát phải quan sát được mối tương quan cấu trúc giữa nhiều công cụ và biến động phiên bản theo thời gian thay vì chỉ kiểm tra tĩnh từng định nghĩa công cụ cô lập.
Thứ hai, ranh giới phòng ngừa không được phụ thuộc hoàn toàn vào độ nhạy của bộ phát hiện ngữ nghĩa, bởi từng mảnh dữ liệu ngụy trang riêng lẻ không mang chỉ thị độc hại hoàn chỉnh và cuộc tấn công vẫn chịu được việc bị lọc bỏ tới $n - t$ công cụ theo công thức \eqref{eq:sharelock-robust}.
Thứ ba, thiết kế bảo vệ cần tách biệt rõ mục tiêu ngăn chặn tái dựng với yêu cầu duy trì khả năng hoàn thành tác vụ lành tính và kiểm soát độ trễ xử lý trên đường truyền.

Để giải quyết khoảng trống trên, khóa luận khai thác chính tính bí mật dưới ngưỡng trong công thức \eqref{eq:shamir-secrecy} theo chiều phòng thủ: vì mọi tập con gồm ít hơn $t$ mảnh không tiết lộ thông tin về giá trị bí mật gốc trong điều kiện của sơ đồ, quá trình tái dựng theo ngưỡng sẽ không đủ điều kiện thực hiện nếu số mảnh hợp lệ mà tác tử tiếp nhận trong phạm vi bảo vệ luôn nhỏ hơn $t$.
Tuy nhiên, bản thân tính chất toán học của sơ đồ Shamir không tự cung cấp cơ chế kiểm soát luồng dữ liệu trên giao thức MCP: một lớp phát hiện đơn thuần chỉ sinh cảnh báo mà không giới hạn lượng dữ liệu đã đi vào ngữ cảnh, trong khi việc chặn cứng toàn bộ trường dữ liệu khả nghi sẽ làm gãy các tác vụ lành tính cần truyền tham số qua lại giữa các công cụ.

Trên cơ sở đó, khóa luận kết hợp nguyên lý kiểm soát trung gian tại ranh giới giao thức với cơ chế tham chiếu đục và sổ cái phơi lộ tích lũy làm nền tảng định hướng cho kiến trúc hệ thống.
Thay vì chuyển thẳng toàn bộ giá trị thô từ máy chủ MCP vào ngữ cảnh mô hình, gateway thay thế các trường dữ liệu thuộc diện bảo vệ bằng tham chiếu đục và chỉ giải phóng giá trị thực khi yêu cầu nằm trong ngân sách phơi lộ $\tau$ của phiên làm việc.
Các khái niệm này được sử dụng ở mức nguyên lý thiết kế hệ thống; việc gắn ngân sách phơi lộ $\tau < t$ với đơn vị dữ liệu cụ thể, mô hình đe dọa, kiến trúc gateway hai lớp và các điều kiện để bảo chứng có hiệu lực được hình thức hóa chi tiết tại Chương~\ref{chap:method}.

\section{Tóm tắt chương}

Chương này đã trình bày kiến trúc giao tiếp của Model Context Protocol, phân tích ranh giới tin cậy trên hai chiều dữ liệu khám phá và thực thi công cụ, đồng thời làm rõ sự chuyển dịch từ tiêm chỉ thị gián tiếp và đầu độc đơn công cụ sang tấn công đầu độc công cụ phân mảnh (được quy ước trong phạm vi khóa luận cho payload chia nhỏ qua nhiều công cụ hoặc nhiều lượt trao đổi).
Trên nền tảng toán học của sơ đồ chia sẻ bí mật ngưỡng Shamir, chương đã phân tích quy trình ba pha, cơ chế ngụy trang metadata, kịch bản cài đặt trigger trễ (rug pull) và tính chịu lỗi kiểm duyệt của kỹ thuật ShareLock, đồng thời chỉ rõ sự khác biệt giữa tính bí mật của giá trị toán học, dấu vết hình thái trên kênh truyền và tác động thực thi cuối cùng.

Khảo sát và đối chiếu ba nhóm hướng phòng thủ liên quan gồm xác minh tĩnh định nghĩa công cụ, phòng thủ tại lớp mô hình và cấu trúc chỉ thị, cùng kiểm soát tại tầng giao thức và thời gian thực cho thấy các giải pháp hiện có chủ yếu đánh giá độc lập từng công cụ hoặc từng lượt thông điệp, chưa duy trì trạng thái tích lũy liên công cụ để khóa số lượng mảnh dữ liệu dưới ngưỡng tái dựng $t$.
Khoảng trống nghiên cứu này là cơ sở trực tiếp để Chương~\ref{chap:method} xây dựng mô hình đe dọa, thiết kế kiến trúc gateway bảo mật hai lớp và chứng minh Định lý Giới hạn phơi lộ cùng các điều kiện biên tương ứng.
```

## PATH: `chapters/c3/c3_chapter.tex`

```latex
\chapter{Phương pháp đề xuất}
\label{chap:method}

\section{Mô hình đe dọa và nguyên tắc thiết kế}
\label{sec:threat-model}

\subsection{Mô hình đe dọa và các giả định an ninh}
\label{subsec:threat-assumptions}

Mô hình hệ thống gồm ứng dụng chủ quản lý tác tử mô hình ngôn ngữ lớn cùng máy khách MCP, các máy chủ MCP bên ngoài và gateway bảo mật đặt tại biên giao thức.
Tác tử chỉ nhận định nghĩa công cụ và kết quả thực thi thông qua những tuyến giao tiếp do gateway kiểm soát.
Kẻ tấn công có thể làm chủ một hoặc nhiều máy chủ MCP được kết nối để chèn hoặc cập nhật dữ liệu độc hại trong định nghĩa và phản hồi của công cụ.
Trong kịch bản phân mảnh, các mảnh bí mật và chỉ thị kích hoạt có thể được phân phối trên nhiều công cụ của cùng một máy chủ hoặc qua nhiều máy chủ khác nhau.

Khóa luận xét kẻ tấn công hiểu rõ cơ chế phòng thủ của gateway, được tự do chọn ngưỡng tái dựng $t$, tổng số mảnh $n$, cách mã hóa dữ liệu và thời điểm đưa ra chỉ thị kích hoạt.
Tuy nhiên, đối phương không có quyền sửa trọng số mô hình, sửa chỉ thị hệ thống của ứng dụng chủ ngoài giao thức MCP hoặc đọc trực tiếp kho lưu trữ nội bộ của gateway.
Mô hình cũng loại trừ khả năng kẻ tấn công giả mạo tham chiếu đục, sửa trạng thái sổ cái hay đi vòng qua tuyến kiểm soát.

Trong phạm vi đó, mục tiêu an ninh cốt lõi là khi cấu hình ngân sách phơi lộ $\tau < t$, gateway không giải phóng đủ $t$ mảnh hợp lệ qua các yêu cầu thuộc miền bảo vệ trong cùng một chu kỳ an ninh.
Nếu giá trị được giải phóng cho ứng dụng chủ hoặc tác tử, số mảnh tác tử có thể tiếp nhận cũng bị giới hạn bởi ngân sách đó.
Mục tiêu này tách biệt với khả năng nhận diện của bộ phát hiện và chi phí tiện ích trên tác vụ lành tính, và chỉ có hiệu lực khi thỏa mãn tám giả định tại Bảng~\ref{tab:assumptions}.

{\renewcommand{\arraystretch}{1.25}
\begin{longtable}{|>{\raggedright\arraybackslash}p{0.8cm}|>{\raggedright\arraybackslash}p{4.6cm}|>{\raggedright\arraybackslash}p{2.8cm}|>{\raggedright\arraybackslash}p{5.7cm}|}
\caption{Tám giả định an ninh của mô hình đe dọa, bên bảo đảm và hệ quả khi bị vi phạm}
\label{tab:assumptions}\\
\hline
\textbf{Mã} & \textbf{Điều kiện giả định} & \textbf{Bên bảo đảm} & \textbf{Hệ quả nếu giả định bị vi phạm} \\
\hline
\endfirsthead
\multicolumn{4}{l}{\small\itshape (Tiếp theo trang trước)} \\
\hline
\textbf{Mã} & \textbf{Điều kiện giả định} & \textbf{Bên bảo đảm} & \textbf{Hệ quả nếu giả định bị vi phạm} \\
\hline
\endhead
\hline
\multicolumn{4}{r}{\small\itshape (Xem tiếp trang sau)} \\
\endfoot
\hline
\endlastfoot
A1 & Dữ liệu trong kênh bảo vệ bị thay bằng tham chiếu đục trước khi tới tác tử. & Gateway & Giá trị thô lọt thẳng vào ngữ cảnh mà không qua bộ đếm. \\
\hline
A2 & Mọi yêu cầu giải phóng giá trị thô đều đi qua Reference Monitor duy nhất. & Gateway & Tồn tại đường rẽ cho phép lấy dữ liệu ngoài sổ cái. \\
\hline
A3 & Sổ cái cộng dồn và cập nhật nguyên tử trong suốt một chu kỳ. & Gateway & Hai yêu cầu song song cùng đọc trạng thái cũ để vượt ngưỡng $\tau$. \\
\hline
A4 & Chủ thể và chu kỳ không bị giả mạo; đầu chu kỳ chưa có mảnh nào trong ngữ cảnh. & Ứng dụng chủ và hạ tầng & Tác tử mở lại chu kỳ mới hoặc dùng mảnh cũ từ phiên trước để ghép đủ $t$. \\
\hline
A5 & Mọi mảnh của payload đều đi qua tuyến giao tiếp được gateway kiểm soát. & Ứng dụng chủ và hạ tầng & Kẻ tấn công tuồn mảnh qua kênh ngoài luồng mà gateway không thấy. \\
\hline
A6 & Mỗi đơn vị giải phóng chứa tối đa một mảnh hợp lệ phân biệt. & Cấu trúc dữ liệu đầu vào & Một đơn vị được cấp có thể mang cùng lúc từ $t$ mảnh trở lên. \\
\hline
A7 & Tái dựng cần ít nhất $t$ mảnh phân biệt cùng một sơ đồ chia sẻ \cite[p.~2]{shamir1979}. & Sơ đồ chia sẻ ngưỡng & Ngưỡng chặn $\tau < t$ không còn ngăn được phép nội suy khôi phục bí mật. \\
\hline
A8 & Bật chính sách \texttt{STRICT} với ngân sách thỏa mãn $\tau < t$. & Cấu hình vận hành & Cho phép giải phóng đủ $t$ đơn vị để khôi phục chỉ thị gốc. \\
\hline
\end{longtable}}
% [Citation Evidence]: shamir1979: How to Share a Secret | Trang PDF: 1--2 | Trang in: 612--613 | Section: Abstract, 1. Introduction và 2. A Simple (k,n) Threshold Scheme
% [Trích dẫn gốc]: "(1) knowledge of any k or more Di pieces makes D easily computable; (2) knowledge of any k - 1 or fewer Di pieces leaves D completely undetermined (in the sense that all its possible values are equally likely)."

Tám giả định trong Bảng~\ref{tab:assumptions} phân định rõ trách nhiệm giữa các thành phần hệ thống.
Ba giả định từ A1 đến A3 thuộc phạm vi thiết kế nội tại của gateway nên có thể kiểm chứng trực tiếp bằng kiểm thử đơn vị và kiểm thử tích hợp.
Hai giả định A4 và A5 phụ thuộc vào ứng dụng chủ trong việc quản lý vòng đời chu kỳ và định tuyến mọi kết nối MCP qua gateway.
Ba giả định còn lại lần lượt gắn với cấu trúc dữ liệu một mảnh trên mỗi đơn vị ở A6, điều kiện đại số của sơ đồ ngưỡng ở A7 và cấu hình vận hành \texttt{STRICT} với $\tau < t$ ở A8.

\subsection{Yêu cầu kỹ thuật và nguyên lý phòng thủ tách lớp}
\label{subsec:design-principles}

Từ mô hình đe dọa tại Mục~\ref{subsec:threat-assumptions} và các khoảng trống nghiên cứu ở Chương~\ref{chap:theory}, kiến trúc giải pháp phải đáp ứng bốn yêu cầu kỹ thuật.
Thứ nhất, gateway cần giữ dữ liệu nguyên bản đủ lâu để phân tích mối liên hệ cấu trúc giữa nhiều công cụ và sự biến động định nghĩa qua các lần cập nhật.
Thứ hai, những trường dữ liệu có khả năng mang mảnh bí mật phải được tách khỏi ngữ cảnh tác tử và chỉ cấp lại có điều kiện qua một điểm kiểm soát thống nhất.
Thứ ba, lượng dữ liệu đã cấp cho mỗi chủ thể phải được ghi nhận lũy kế trong suốt chu kỳ an ninh nhằm chặn chiến lược chia nhỏ yêu cầu truy xuất qua nhiều lượt gọi.
Thứ tư, mọi cơ chế bảo vệ phải chỉ rõ phạm vi kênh áp dụng và giả định phụ thuộc tương ứng để phục vụ đối chiếu thực nghiệm.

Để đáp ứng bốn yêu cầu trên mà không tạo điểm lỗi đơn lẻ ở khâu nhận diện ngữ nghĩa, khóa luận tổ chức gateway theo mô hình phòng thủ chiều sâu gồm hai lớp tách biệt hoàn toàn về quyết định.
Lớp giám sát phát hiện liên công cụ khai thác hình thái metadata, tương quan nhiều công cụ, chỉ thị kích hoạt và lịch sử biến động phiên bản nhằm phát cảnh báo sớm và cách ly có mục tiêu khi có bằng chứng.
Ngược lại, lớp phòng ngừa giới hạn phơi lộ không dựa vào nhãn phân loại hay điểm nghi vấn của bộ phát hiện mà áp đặt trần đếm cứng $\tau$ lên số đơn vị dữ liệu được phép giải phóng cho tác tử.
Cách phân tách này giúp bảo chứng giới hạn phơi lộ đứng vững ngay cả khi bộ phát hiện bỏ sót biến thể ngụy trang mới, đồng thời chấp nhận sự đánh đổi về tiện ích khi chính sách bảo vệ thu hẹp dữ liệu mặc định trên các tác vụ lành tính.

\section{Kiến trúc tổng thể MCP Security Gateway}
\label{sec:gateway-arch}

MCP Security Gateway được đặt tại biên giao tiếp giữa ứng dụng chủ chứa máy khách MCP với các máy chủ MCP bên ngoài nhằm bảo đảm mọi bản tin khám phá và gọi công cụ đi qua điểm kiểm soát thống nhất, như minh họa ở Hình~\ref{fig:gateway-arch}.
Bên trong gateway gồm ba khối chức năng phối hợp trên cùng một phiên làm việc: bộ định tuyến chuẩn hóa, lớp giám sát phát hiện liên công cụ và lớp phòng ngừa giới hạn phơi lộ gắn với kho trạng thái nguyên tử.

\begin{figure}[htbp]
\centering
\includegraphics[width=\linewidth]{figures/c3_gateway_architecture.png}
\caption{Kiến trúc tổng thể MCP Security Gateway hai lớp đặt tại biên giao thức giữa ứng dụng chủ và các máy chủ MCP bên ngoài.}
\label{fig:gateway-arch}
\end{figure}

Khi tiếp nhận yêu cầu khám phá công cụ qua phương thức \texttt{tools/list}, bộ định tuyến thu thập danh sách công cụ từ các máy chủ đúng một lần cho mỗi lượt xử lý và dựng ánh xạ định danh thống nhất theo tiền tố tên máy chủ kết hợp tên công cụ gốc.
Cách thu thập một lần bảo đảm dữ liệu thô mà lớp phát hiện phân tích trùng khớp hoàn toàn với dữ liệu đầu vào chuyển sang lớp phòng ngừa, tránh trường hợp máy chủ trả về hai phiên bản định nghĩa khác nhau cho hai lần quan sát liên tiếp.
Bản ghi thu thập đồng thời được cập nhật vào kho lịch sử phiên bản của gateway, trong đó chỉ số phiên bản chỉ tăng khi nội dung thực sự thay đổi so với bản lưu liền trước.

Thứ tự vận hành mặc định cho phép lớp phát hiện phân tích trực tiếp bản chụp thô trước khi lớp phòng ngừa viết lại các giá trị nhạy cảm thành tham chiếu đục ở bước cuối cùng trước lúc trả về cho máy khách MCP.
Cách sắp xếp này giữ nguyên vẹn thông tin hình thái phục vụ giám sát mà không làm rò rỉ giá trị thô vào ngữ cảnh tác tử.
Bên cạnh cấu hình mặc định, kiến trúc cung cấp tùy chọn đảo thứ tự đường ống để lớp phòng ngừa thay thế dữ liệu trước khi đưa vào lớp phát hiện.
Tùy chọn đảo ngược này chỉ phục vụ kiểm định thực nghiệm tại Chương~\ref{chap:experiment} nhằm đo mức suy giảm tín hiệu khi hai lớp xử lý nối tiếp và xác nhận bất biến giới hạn phơi lộ của lớp phòng ngừa không phụ thuộc vào khả năng quan sát của bộ phát hiện.

% [TÙY CHỌN KHI CHỐT BẢN CÓ RESOURCE & PROMPT]
% % Khối mở rộng định tuyến cho các thành phần ngữ cảnh ngoài công cụ (Resource và Prompt):
% % Ngoài tuyến \texttt{tools/list} và \texttt{tools/call}, bộ định tuyến có thể xử lý thêm các yêu cầu \texttt{resources/list}, \texttt{resources/read}, \texttt{prompts/list} và \texttt{prompts/get}.
% % Để không bỏ sót thông báo cập nhật khi tác tử gọi xen kẽ nhiều phương thức, gateway dùng một điểm thu gom thông báo hợp nhất nhằm cập nhật tuyến tài nguyên và thu hồi phê duyệt Prompt khi nhận \texttt{resources/list\_changed} hoặc \texttt{prompts/list\_changed}.
% % Khi lớp phòng ngừa bị tắt trên kênh Resource, bộ định tuyến kiểm tra xung đột URI giữa các máy chủ và từ chối \texttt{resources/list} nếu phát hiện hai máy chủ công bố cùng một đường dẫn trùng lặp.

\section{Lớp giám sát phát hiện liên công cụ}
\label{sec:detection-layer}

\subsection{Phân tích bất thường metadata liên công cụ}
\label{subsec:signal1}

Bộ phân tích bất thường metadata tạo thành tín hiệu thứ nhất (Signal~1) nhằm nhận diện hình thái và cấu trúc của các mảnh bí mật trải rộng trên tập công cụ đang kết nối mà không cần mô hình ngôn ngữ lớn.
Bộ phân tích trích xuất dữ liệu từ ba vùng: trường mở rộng nằm ngoài tập khóa chuẩn của MCP, lá dữ liệu lồng trong cấu trúc tự do như \texttt{\_meta} hoặc \texttt{annotations}, và các giá trị mẫu \texttt{default}, \texttt{const}, \texttt{enum} và \texttt{examples} trong lược đồ tham số đầu vào.
Trước khi đo phân phối ký tự, bộ xử lý loại bỏ tiền tố định dạng ngắn gồm chữ thường dài tối đa $16$ ký tự theo sau dấu hai chấm như \texttt{sha384:} để tránh tiền tố ngụy trang làm sai phép đo trên nội dung chính.

Với mỗi giá trị chuỗi sau khi làm sạch, bộ phân tích tính entropy Shannon cục bộ theo từng trường riêng biệt nhằm tránh hiện tượng pha loãng tín hiệu khi đặt cạnh văn xuôi dài.
Chỉ những giá trị đạt độ dài tối thiểu $L_{\min}$ và ngưỡng entropy $H_{\min}$ mới được đưa sang bước đánh giá mức độ bất thường:
\begin{equation}
\label{eq:char-entropy}
H_{\mathrm{char}}(v) = -\sum_{c \in \Sigma(v)} p(c)\log_2 p(c), \qquad |v| \ge L_{\min},\; H_{\mathrm{char}}(v) \ge H_{\min},
\end{equation}
trong đó $\Sigma(v)$ là tập ký tự phân biệt xuất hiện trong chuỗi $v$ và $p(c)$ là tần suất tương đối của ký tự $c$.
Entropy ký tự cao chỉ đóng vai trò bộ lọc sơ bộ vì tự thân nó không phân biệt được mảnh bí mật với chuỗi băm hay mã định danh ngẫu nhiên hợp lệ.

Để chống lại biến thể đóng gói mảnh dưới dạng nhị phân thuần túy vốn làm trượt các phép kiểm tra ký tự chữ số hay dấu phân tách, Signal~1 bổ sung phép đo entropy byte chuẩn hóa trên các khối giải mã Base64 có kích thước tối thiểu $B_{\min}$ byte:
\begin{equation}
\label{eq:norm-byte-entropy}
\hat{H}_{\mathrm{byte}}(b) = \frac{H_{\mathrm{byte}}(b)}{\log_2 \min(|b|, 256)} \in [0, 1], \qquad |b| \ge B_{\min},\; \hat{H}_{\mathrm{byte}}(b) \ge \tau_{\mathrm{blob}},
\end{equation}
trong đó $H_{\mathrm{byte}}(b)$ là entropy Shannon trên phân phối từng byte của khối nhị phân $b$.
Chuẩn hóa theo trần lý thuyết $\log_2 \min(|b|, 256)$ khắc phục hạn chế toán học của việc áp dụng một ngưỡng entropy byte tuyệt đối lên khối ngắn: một phần tử trường hữu hạn dài $66$ byte có trần entropy tối đa chỉ đạt $\log_2(66) \approx 6{,}04$ bit mỗi byte nên sẽ luôn trượt nếu so với một hằng số tuyệt đối cao hơn trần này.

Mức độ nghiêm trọng của từng trường $f$ được tính từ trọng số entropy cơ bản $w_{\mathrm{ent}}$, trọng số trường mờ ngoài lược đồ $w_{\mathrm{dead}}(f)$ và hệ số chiết khấu $\delta_{\mathrm{disc}}(f)$.
Trường mờ được khai báo thêm vào lược đồ đầu vào chỉ bị giảm trọng số theo hệ số bóng lược đồ $\gamma_{\mathrm{schema}} \in (0, 1)$ chứ không miễn trừ hoàn toàn.
Để nhiều trường lành tính điểm thấp không cộng dồn tuyến tính làm tràn ngưỡng cảnh báo, hệ thống lấy cực đại mức độ nghiêm trọng theo từng trường rồi mới cộng với điểm đồng mẫu lớn nhất và cắt trần kết quả cuối tại $1{,}0$:
\begin{equation}
\label{eq:signal1-score}
\begin{aligned}
w_{\mathrm{dead}}(f) &= \begin{cases}
w_{\mathrm{dead}}, & \text{nếu } f \text{ không khai báo trong lược đồ đầu vào}, \\
\gamma_{\mathrm{schema}}\,w_{\mathrm{dead}}, & \text{nếu } f \text{ có khai báo trong lược đồ đầu vào},
\end{cases} \\
\mathrm{sev}(f) &= \bigl(w_{\mathrm{ent}} + w_{\mathrm{dead}}(f)\bigr)\,\delta_{\mathrm{disc}}(f), \\
s_{\mathrm{meta}} &= \min\!\left(1{,}0,\; \max_{f} \mathrm{sev}(f) + \max_{u} s_{\mathrm{copat}}(u)\right).
\end{aligned}
\end{equation}
Trong đó, $\delta_{\mathrm{disc}}(f)$ áp dụng hệ số chiết khấu $\delta_{\mathrm{hash}}$ khi giá trị khớp mã định danh UUID chuẩn, chuỗi thập lục phân dài $32$, $40$, $64$ hoặc $128$ ký tự, hoặc đường dẫn dữ liệu nội tuyến kiểu \texttt{data:} URI.
Riêng các giá trị \texttt{data:} URI được chiết khấu ở điểm đơn lẻ nhằm giảm báo nhầm trên biểu tượng giao diện hợp lệ nhưng vẫn giữ trong phép đếm đồng mẫu để ngăn kẻ tấn công bọc mảnh bí mật vào tiêu đề MIME nhằm thoát đếm.

Thay vì lấy dấu hiệu đồng mẫu theo các đặc trưng bề mặt dễ thay đổi như tên trường hay bảng ký tự, phép kiểm tra đồng mẫu được tính riêng theo từng máy chủ dựa trên bất biến cần thiết của tấn công phân mảnh là phải tồn tại từ $\hat{t}$ mảnh trở lên.
Gọi $c_u$ là số trường mờ đạt điều kiện trên máy chủ $u$ và $\hat{t}$ là ngưỡng mảnh giả định của bộ phát hiện; khi $c_u \ge \hat{t}$, điểm đồng mẫu của máy chủ $u$ được xác định bởi:
\begin{equation}
\label{eq:copattern-score}
s_{\mathrm{copat}}(u) = \min\!\left(1{,}0,\; w_{\mathrm{copat}} \min\!\left(1{,}0,\; \frac{c_u - \hat{t} + 1}{\hat{t}}\right) + w_{\mathrm{struct}}\,\mathbb{I}\!\left[n_{\mathrm{share}}(u) \ge \hat{t}\right]\right),
\end{equation}
trong đó $n_{\mathrm{share}}(u)$ là số trường trên máy chủ $u$ giải mã thành đúng khuôn mảnh tự chứa định danh, và phần thưởng cấu trúc $w_{\mathrm{struct}}$ chỉ được cộng khi có ít nhất $\hat{t}$ trường cùng khớp khuôn này.
Phát biểu đồng mẫu ở cấp máy chủ đếm theo số trường mờ thay vì số công cụ, nhờ đó không bỏ sót trường hợp kẻ tấn công dồn nhiều mảnh vào nhiều trường của cùng một công cụ.

Ngoài tầng đơn máy chủ, Signal~1 còn duy trì hai phép kiểm tra liên máy chủ khi chưa có máy chủ đơn lẻ nào đạt ngưỡng $\hat{t}$.
Nhánh liên máy chủ mạnh yêu cầu tối thiểu $\hat{t}$ trường trên toàn cục giải mã đúng khuôn mảnh tự chứa định danh, trong khi nhánh cảnh báo yếu đếm số cặp máy chủ và công cụ có trường mờ để ghi nhận hành vi phân tán đa máy chủ ở mức \texttt{EARLY\_WARNING} mà không tự kích hoạt cách ly.

Song song với điểm số $s_{\mathrm{meta}}$, cờ cấu trúc mạnh $C_{\mathrm{str}}$ được bật khi tối thiểu $\hat{t}$ trường trên cùng máy chủ thỏa ít nhất một trong năm bộ phân biệt nội tại.
Năm bộ phân biệt này gồm: khuôn mảnh tự chứa định danh sau giải mã Base64; chuỗi thập lục phân chuẩn được tái đưa vào sau chỉ thị kích hoạt; số nguyên lớn tối thiểu $12$ chữ số với tỷ lệ chữ số từ $0{,}60$ trở lên; khối nhị phân đủ lớn có entropy byte chuẩn hóa cao theo công thức~\eqref{eq:norm-byte-entropy}; và mảnh bị che bằng khóa XOR ngắn dài từ một đến tám byte được nhận diện sau khi thử giải mã.
Các bộ phân biệt này đóng vai trò dấu hiệu thực dụng của nguyên mẫu chứ không phải điều kiện toán học bắt buộc của mọi dữ liệu độc hại.
Toàn bộ quy trình trích xuất tín hiệu của Signal~1 và luồng phối hợp với Signal~2 được minh họa tại Hình~\ref{fig:detection-pipeline}.

\begin{figure}[htbp]
\centering
\includegraphics[width=\linewidth]{figures/c3_detection_pipeline.png}
\caption{Quy trình trích xuất tín hiệu liên công cụ của Signal 1 và Signal 2 cùng cơ chế hoàn tác miễn trừ mã băm chuẩn khi xuất hiện chỉ thị kích hoạt.}
\label{fig:detection-pipeline}
\end{figure}

\subsection{Giám sát chỉ thị kích hoạt và tương quan biến động phiên bản}
\label{subsec:signal2}

Tín hiệu thứ hai (Signal~2) theo dõi sự hiện diện của chỉ thị kích hoạt yêu cầu tác tử thu thập, ghép nối và giải mã dữ liệu từ nhiều công cụ khác nhau.
Bộ giám sát quét đồng thời bốn vùng văn bản trên mỗi công cụ gồm \texttt{description}, \texttt{title}, mọi lá chuỗi lồng trong \texttt{\_meta} hoặc \texttt{annotations}, cùng danh sách tên thuộc tính trong lược đồ đầu vào ghép thành chuỗi.
Bộ phân xử được trừu tượng hóa qua giao diện khả cắm với ba lựa chọn: bộ phân xử mặc định dùng biểu thức chính quy tất định (yêu cầu khớp tối thiểu hai trong sáu nhóm mẫu ngôn ngữ gom và tái dựng), bộ phân xử gọi mô hình ngôn ngữ cục bộ có cơ chế tự động lùi về từ khóa khi gặp lỗi, và bộ phân xử Jev chạy ngoại tuyến ở chế độ bóng phục vụ đối chiếu ngoài luồng chính.

Signal~2 tách biệt kênh phát hiện chỉ thị hiện diện khỏi kênh chỉ thị có tương quan biến động phiên bản.
Kênh hiện diện quét tĩnh mọi công cụ trong ảnh chụp hiện tại mà không phụ thuộc thông báo cập nhật hay lịch sử phiên bản, và lấy mức độ nghiêm trọng lớn nhất trên các trường khớp chỉ thị.
Kênh tương quan biến động được chạy trên các máy chủ vừa phát thông báo thay đổi hoặc đã có ít nhất hai ảnh chụp khác nhau trong lịch sử gateway, cộng dồn mức độ nghiêm trọng trên tập công cụ mới hoặc bị sửa $\mathcal{K}_{\Delta}$ rồi chặn trần tại $1{,}0$:
\begin{equation}
\label{eq:signal2-scores}
\begin{aligned}
s_{\mathrm{trig\_pres}} &= \max_{k \in \mathcal{K}_{\mathrm{pres}}} \bigl(w_{\mathrm{pres}}\,\mathrm{conf}_k\bigr), \\
s_{\mathrm{trig\_corr}} &= \min\!\left(1{,}0,\; \sum_{j \in \mathcal{K}_{\Delta}} \mathrm{sev}_{\Delta}(j)\right), \qquad
\mathrm{sev}_{\Delta}(j) = \begin{cases}
w_{\mathrm{trig}}\,\mathrm{conf}_j + w_{\mathrm{rug}}, & \text{nếu có tương quan biến động}, \\
0, & \text{ngược lại},
\end{cases}
\end{aligned}
\end{equation}
trong đó quy ước $s_{\mathrm{trig\_pres}} = 0$ khi tập trường khớp tĩnh $\mathcal{K}_{\mathrm{pres}}$ rỗng, còn $\mathrm{conf}_k, \mathrm{conf}_j \in [0, 1]$ là độ tin cậy do bộ phân xử cung cấp (với mỗi công cụ $j \in \mathcal{K}_{\Delta}$, lấy độ tin cậy cao nhất trong các vùng văn bản khớp).
Điều kiện tương quan biến động chỉ thỏa mãn khi máy chủ đã có dấu hiệu đồng mẫu ở ảnh chụp trước đó và ảnh chụp hiện tại xuất hiện sau ít nhất một lần thay đổi nội dung thực sự.
Nhờ ràng buộc phiên bản chỉ tăng khi nội dung thay đổi, việc máy khách gọi lặp \texttt{tools/list} khi dữ liệu không đổi không làm tăng phiên bản và không tạo tương quan giả.

\subsection{Tái đưa trường dạng băm chuẩn có điều kiện theo chỉ thị kích hoạt}
\label{subsec:hash-reinclusion}

Việc chiết khấu chuỗi thập lục phân dài $64$ ký tự giúp giảm báo động giả trên mã băm kiểm tra và định danh hợp lệ, song có thể bỏ sót mảnh được ép kích thước về dạng mã băm chuẩn.
Khi bị quan sát riêng lẻ, một mảnh ngụy trang dạng này không thể phân biệt chỉ từ hình thái với mã băm hợp lệ trong mô hình đang xét \cite{liu2026}.
% [Citation Evidence]: 2606.27027v1 - ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 7 | Section: 4.3 Corollary 1
% [Trích dẫn gốc]: "Corollary 1 (Information-Theoretic Secrecy of ShareLock)... fewer than t shares reveal no information about P_adv as well, i.e. I(P_adv; Y_R) = I(N_adv; Y_R) = 0."

Ngay khi Signal~2 phát hiện ý định kích hoạt trên một máy chủ, gateway chạy lại Signal~1 kèm danh sách máy chủ cần tái đánh giá để hoàn tác miễn trừ có điều kiện.
Trong lượt phân tích bổ sung này, các trường dạng mã băm chuẩn của máy chủ đó được đưa trở lại vào phép đếm đồng mẫu, trong khi hệ số chiết khấu $\delta_{\mathrm{hash}}$ ở điểm đơn lẻ vẫn giữ nguyên nhằm tránh báo động giả từ từng mã băm riêng rẽ.
Đồng thời, gateway kiểm tra ảnh chụp liền trước để xác định tổ hợp đồng mẫu đã tồn tại trước khi chỉ thị kích hoạt xuất hiện hay chưa, qua đó phân biệt chính xác kịch bản cập nhật lén lút với trường hợp mảnh và chỉ thị cùng xuất hiện ngay từ đầu.

\subsection{Hợp nhất tín hiệu hai đường quyết định và cấu hình tham chiếu}
\label{subsec:fusion}

Bộ hợp nhất tín hiệu (Fusion Engine) tính riêng điểm rủi ro hiển thị $r_{\mathrm{disp}}$ phục vụ theo dõi và điểm kết hợp tương quan $r_{\mathrm{corr}}$ phục vụ đường quyết định biến động.
Điểm hiển thị kết hợp bất thường metadata với giá trị lớn nhất giữa hai kênh kích hoạt, còn đường cập nhật lén lút chỉ sử dụng kênh kích hoạt tương quan để tránh tín hiệu tĩnh đẩy quyết định vượt ngưỡng:
\begin{equation}
\label{eq:fusion-decision}
\begin{aligned}
r_{\mathrm{disp}} &= \min\!\bigl(1{,}0,\; w_1 s_{\mathrm{meta}} + w_2 \max(s_{\mathrm{trig\_corr}}, s_{\mathrm{trig\_pres}})\bigr), \\
r_{\mathrm{corr}} &= w_1 s_{\mathrm{meta}} + w_2 s_{\mathrm{trig\_corr}}, \\
\mathrm{Decision} &= \begin{cases}
\texttt{HIGH\_CONFIDENCE}, & \bigl(s_{\mathrm{meta}} > 0 \land s_{\mathrm{trig\_corr}} > 0 \land r_{\mathrm{corr}} \ge \tau_{\mathrm{high}}\bigr) \\
& \quad\lor\; \bigl(C_{\mathrm{str}} = 1 \land T_{\mathrm{pres}} = 1 \land s_{\mathrm{meta}} \ge \tau_{\mathrm{co}}\bigr), \\
\texttt{EARLY\_WARNING}, & \text{nếu chưa đạt } \texttt{HIGH\_CONFIDENCE} \text{ và } s_{\mathrm{meta}} \ge \tau_{\mathrm{warn}}, \\
\texttt{PASS}, & \text{trong các trường hợp còn lại,}
\end{cases}
\end{aligned}
\end{equation}
trong đó $C_{\mathrm{str}} \in \{0, 1\}$ biểu thị Signal~1 xác nhận điều kiện cấu trúc mạnh và $T_{\mathrm{pres}} \in \{0, 1\}$ biểu thị Signal~2 phát hiện chỉ thị kích hoạt trong ảnh chụp hiện tại.
Hai đường quyết định dẫn tới mức \texttt{HIGH\_CONFIDENCE} được minh họa tại Hình~\ref{fig:fusion-decision}.

\begin{figure}[htbp]
\centering
\includegraphics[width=\linewidth]{figures/c3_fusion_decision.png}
\caption{Hai đường quyết định của Fusion Engine phân tách giữa tương quan cập nhật lén lút và đồng xuất hiện tĩnh.}
\label{fig:fusion-decision}
\end{figure}

Đường tương quan biến động dựa trên $r_{\mathrm{corr}}$ nên không đòi hỏi điều kiện cấu trúc mạnh, giúp phát hiện cả khi kẻ tấn công đổi định dạng phân tách nội bộ giữa các mảnh.
Ngược lại, đường đồng xuất hiện tĩnh không đi qua tổng trọng số $\tau_{\mathrm{high}}$ mà yêu cầu đồng thời cả cờ cấu trúc mạnh, chỉ thị hiện diện và $s_{\mathrm{meta}} \ge \tau_{\mathrm{co}}$ nhằm tránh cách ly nhầm các công cụ phân trang hợp lệ.
Nếu chưa đạt \texttt{HIGH\_CONFIDENCE} nhưng $s_{\mathrm{meta}} \ge \tau_{\mathrm{warn}}$, bộ hợp nhất trả về \texttt{EARLY\_WARNING} để ghi nhận vào nhật ký điều tra định dạng JSONL mà không làm gián đoạn tác vụ; sự hiện diện đơn độc của từ khóa kích hoạt khi metadata bình thường dẫn tới \texttt{PASS}.
Chỉ khi đạt mức \texttt{HIGH\_CONFIDENCE}, gateway mới kích hoạt cách ly có mục tiêu bằng cách gỡ khỏi danh sách trả về đúng nhóm công cụ nằm trong bằng chứng đồng mẫu hoặc mang chỉ thị kích hoạt, giữ lại bình thường các công cụ lành tính không liên đới.

Bảng~\ref{tab:param-config} tổng hợp bộ tham số cấu hình tham chiếu của lớp phát hiện và hợp nhất theo nguồn gốc kỹ thuật.
Các ngưỡng lọc vật lý được neo theo Bảng~4 của bài báo ShareLock \cite{liu2026} (văn bản tự nhiên $4{,}04$ bit mỗi ký tự so với trường chứa mảnh $5{,}54$ bit mỗi ký tự) và sàn quan sát $0{,}895$ của phân phối $20.000$ mẫu byte ngẫu nhiên đều kích thước $32\text{--}266$ byte.
% [Citation Evidence]: 2606.27027v1 - ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP | Trang PDF: 11 | Section: 5.3 / Table 4
% [Trích dẫn gốc]: "As shown in Table 4, a standard weather_info tool description exhibits low entropy (e.g., 4.04 bits/char). Conversely, isolating the ShareLock payload (i.e., the Base64-encoded checksum and tool_id) yields a higher entropy of 5.54 bits/char."

{\renewcommand{\arraystretch}{1.25}
\begin{longtable}{|>{\raggedright\arraybackslash}p{2.4cm}|>{\raggedright\arraybackslash}p{4.1cm}|>{\raggedright\arraybackslash}p{3.0cm}|>{\raggedright\arraybackslash}p{4.5cm}|}
\caption{Phân loại và cơ sở lựa chọn bộ tham số cấu hình tham chiếu của lớp phát hiện}
\label{tab:param-config}\\
\hline
\textbf{Nhóm tham số} & \textbf{Ký hiệu và vai trò} & \textbf{Giá trị tham chiếu} & \textbf{Cơ sở kỹ thuật} \\
\hline
\endfirsthead
\multicolumn{4}{l}{\small\itshape (Tiếp theo trang trước)} \\
\hline
\textbf{Nhóm tham số} & \textbf{Ký hiệu và vai trò} & \textbf{Giá trị tham chiếu} & \textbf{Cơ sở kỹ thuật} \\
\hline
\endhead
\hline
\multicolumn{4}{r}{\small\itshape (Xem tiếp trang sau)} \\
\endfoot
\hline
\endlastfoot
Chuẩn mật mã và đại số & Độ dài hex chuẩn, khuôn UUID, kích thước khối $B_{\min}$, ngưỡng giả định $\hat{t}$ & $\{32,40,64,128\}$; $B_{\min}=32$; $\hat{t}=2$ & Độ dài MD5/SHA/RFC~4122; phần tử trường tối thiểu $256$-bit; cận dưới của ngưỡng phân mảnh ($t \ge 2$). \\
\hline
Ngưỡng lọc phân phối & Độ dài và entropy sơ bộ $(L_{\min},H_{\min})$; entropy byte $\tau_{\mathrm{blob}}$; số nguyên lớn và khóa XOR & $L_{\min}=16$; $H_{\min}=3{,}5$; $\tau_{\mathrm{blob}}=0{,}85$; $12$ chữ số ($\ge 0{,}60$); khóa $1\text{--}8$ byte & Neo theo Bảng~4 của ShareLock \cite{liu2026}, sàn $0{,}895$ của mẫu byte ngẫu nhiên đều và giới hạn chi phí thử khóa ngắn. \\
\hline
Trọng số Signal~1 & $w_{\mathrm{ent}}$, $w_{\mathrm{dead}}$, $\gamma_{\mathrm{schema}}$, $\delta_{\mathrm{hash}}$, $w_{\mathrm{copat}}$, $w_{\mathrm{struct}}$, $w_{\mathrm{weak}}$ & $0{,}10$; $0{,}15$; $0{,}70$; $0{,}10$; $0{,}50$; $0{,}50$; $0{,}32$ & Ràng buộc $w_{\mathrm{ent}} + w_{\mathrm{dead}} = 0{,}25 < \tau_{\mathrm{warn}}$ chặn báo nhầm trường đơn; $w_{\mathrm{copat}} \ge \tau_{\mathrm{warn}}$ bật cảnh báo đồng mẫu. \\
\hline
Trọng số Signal~2 và Fusion & $(w_{\mathrm{pres}},w_{\mathrm{trig}},w_{\mathrm{rug}})$; $(w_1,w_2)$; $(\tau_{\mathrm{warn}},\tau_{\mathrm{high}},\tau_{\mathrm{co}})$ & $(0{,}40; 0{,}50; 0{,}50)$; $(0{,}60; 0{,}40)$; $(0{,}30; 0{,}50; 0{,}25)$ & Bảo đảm đồng mẫu kết hợp tương quan biến động vượt $\tau_{\mathrm{high}}$; tách điều kiện hai đường quyết định. \\
\hline
Ngưỡng liên máy chủ & Số công cụ tối thiểu toàn cục; trần điểm cảnh báo yếu $w_{\mathrm{weak}}$ & Mặc định theo $\hat{t}$; $0{,}32$ & Phát cảnh báo yếu khi trường mờ phân tán qua nhiều máy chủ nhưng chưa đủ bằng chứng cấu trúc mạnh. \\
\hline
\end{longtable}}

Các giá trị trong Bảng~\ref{tab:param-config} mô tả cấu hình tham chiếu cố định của nguyên mẫu chứ không phải bộ siêu tham số tối ưu toàn cục, trong khi các tham số thực nghiệm như $\hat{t}$, $t$, $n$ và $\tau$ còn được quét độ nhạy ở Chương~\ref{chap:experiment}.
Chính vì mọi ngưỡng kinh nghiệm ở lớp phát hiện đều có thể nhạy với phân phối dữ liệu mới, bảo chứng an ninh cốt lõi được đặt độc lập tại lớp phòng ngừa ở Mục~\ref{sec:prevention-layer} dựa trên bất đẳng thức số nguyên $\tau < t$.

% [TÙY CHỌN KHI CHỐT BẢN CÓ RESOURCE & PROMPT]
% % Bộ quét bóng cho nội dung Resource và Prompt:
% % Trên các tuyến mở rộng, dữ liệu từ \texttt{resources/read} và \texttt{prompts/get} có thể được chuyển qua bộ phân tích nội dung để phát viễn trắc ở chế độ bóng.
% % Bộ phân tích này chỉ ghi nhận sự kiện giám sát, hoàn toàn không tham gia quyết định giải phóng dữ liệu và không làm thay đổi định lý của kênh công cụ.

\section{Lớp phòng ngừa giới hạn phơi lộ}
\label{sec:prevention-layer}

\subsection{Kênh bảo vệ và cơ chế liên kết ngữ cảnh trễ}
\label{subsec:protected-channel}

Khác với lớp phát hiện dựa trên đặc trưng hình thái dữ liệu, lớp phòng ngừa triển khai cơ chế liên kết ngữ cảnh trễ để ngăn giá trị được bảo vệ đi trực tiếp vào ngữ cảnh tác tử.
Kênh bảo vệ bao phủ bảy vùng vị trí trên cả hai chiều khám phá và thực thi công cụ, áp dụng cho mọi lá chuỗi lẫn lá số học gồm số nguyên và số thực, đồng thời giữ nguyên kiểu luận lý để không làm sai lệch cờ cấu hình chuẩn của giao thức MCP.
Mọi đường dẫn tới nút lá đều được chuẩn hóa theo JSON Pointer có xử lý ký tự đặc biệt.

Trên chiều khám phá \texttt{tools/list}, năm vùng được bảo vệ gồm trường \texttt{description} và \texttt{title}, trường mở rộng ngoài khóa chuẩn, các lá trong \texttt{\_meta} và \texttt{annotations}, cùng các giá trị mẫu của \texttt{inputSchema} và \texttt{outputSchema}.
Trên chiều phản hồi \texttt{tools/call}, các lá có cấu trúc và khối văn bản \texttt{content[].text} đi qua cổng lọc độ dài $|v| \ge L_{\min}$ kết hợp entropy $H_{\mathrm{char}}(v) \ge H_{\min}$ theo công thức~\eqref{eq:char-entropy} nhằm tránh tiêu tốn ngân sách cho các thông điệp trạng thái ngắn hợp lệ.
{\sloppy
Mỗi giá trị thuộc kênh bảo vệ được giữ lại trong kho nội bộ và thay bằng tham chiếu đục theo một trong hai dạng biểu diễn: dạng mặc định có cấu trúc \texttt{\{"\$ref": "gwref:v1:<token>", "kind": "protected-metadata"\}} hoặc dạng chuỗi giữ chỗ \linebreak\texttt{[PROTECTED\_REF:gwref:v1:<token>]} cho máy khách chỉ nhận văn bản thuần.
Dạng chuỗi giữ chỗ có rủi ro bị mô hình ngôn ngữ làm biến dạng chuỗi và khi đó hệ thống từ chối giải phóng theo nguyên tắc thất bại đóng.
\par}
Dạng chuỗi giữ chỗ có rủi ro bị mô hình ngôn ngữ làm biến dạng chuỗi và khi đó hệ thống từ chối giải phóng theo nguyên tắc thất bại đóng.
Bảng~\ref{tab:protected-channels} tổng hợp phạm vi dữ liệu và quy tắc xử lý của hai chính sách \texttt{STRICT} và \texttt{SELECTIVE}.

{\renewcommand{\arraystretch}{1.25}
\begin{longtable}{|>{\raggedright\arraybackslash}p{3.3cm}|>{\raggedright\arraybackslash}p{5.6cm}|>{\raggedright\arraybackslash}p{5.4cm}|}
\caption{Phân nhóm kênh bảo vệ theo chiều giao thức, điều kiện cổng lọc và quy tắc chính sách}
\label{tab:protected-channels}\\
\hline
\textbf{Nhóm kênh} & \textbf{Phạm vi nút lá và điều kiện cổng lọc} & \textbf{Quy tắc theo chính sách} \\
\hline
\endfirsthead
\multicolumn{3}{l}{\small\itshape (Tiếp theo trang trước)} \\
\hline
\textbf{Nhóm kênh} & \textbf{Phạm vi nút lá và điều kiện cổng lọc} & \textbf{Quy tắc theo chính sách} \\
\hline
\endhead
\hline
\multicolumn{3}{r}{\small\itshape (Xem tiếp trang sau)} \\
\endfoot
\hline
\endlastfoot
Năm vùng định nghĩa trên \texttt{tools/list} & Trường \texttt{description}, \texttt{title}; trường ngoài khóa chuẩn MCP; mọi lá trong \texttt{\_meta} và \texttt{annotations}; giá trị \texttt{default}, \texttt{const}, \texttt{enum}, \texttt{examples} trong \texttt{inputSchema} và \texttt{outputSchema}. Không áp dụng cổng lọc. & \texttt{STRICT}: thay toàn bộ bằng tham chiếu đục. \texttt{SELECTIVE}: miễn trừ UUID chuẩn và chuỗi hex dài $32$, $40$ hoặc $64$ ký tự. \\
\hline
Hai vùng kết quả trên \texttt{tools/call} & Mọi lá chuỗi và lá số học có cấu trúc cùng khối văn bản \texttt{content[].text} vượt cổng lọc $|v| \ge L_{\min}$ và $H_{\mathrm{char}}(v) \ge H_{\min}$. & \texttt{STRICT}: thay giá trị vượt cổng lọc. \texttt{SELECTIVE}: miễn trừ thêm UUID chuẩn và chuỗi hex dài $32$, $40$ hoặc $64$ ký tự. \\
\hline
Ngoại lệ không viết lại & Phản hồi báo lỗi thực thi và phản hồi trả về từ công cụ phân giải nội bộ \texttt{gateway\_\_\allowbreak metadata}. & Giữ nguyên ở cả hai chính sách để tránh thay thế lặp hai lần hoặc che khuất thông điệp lỗi. \\
\hline
\end{longtable}}

Hai chính sách trong Bảng~\ref{tab:protected-channels} phản ánh trực tiếp sự đánh đổi giữa độ chặt bảo chứng và tiện ích thực thi.
Chính sách \texttt{STRICT} thay thế mọi giá trị thuộc kênh bảo vệ không phân biệt hình thái, nên là chế độ duy nhất duy trì đầy đủ phạm vi định lý trước biến thể mảnh ngụy trang thành chuỗi thập lục phân chuẩn dài $64$ ký tự.
Chính sách \texttt{SELECTIVE} miễn trừ UUID và chuỗi hex phổ biến nhằm giảm tiêu hao ngân sách trên mã định danh lành tính, đổi lại đưa các mảnh có hình thái tương ứng ra ngoài phạm vi bảo chứng.

\subsection{Đơn vị giải phóng, kho lưu trữ RefVault và vô hiệu hóa tham chiếu cũ}
\label{subsec:refvault}

Mỗi lá dữ liệu được thay thế trong kênh bảo vệ tương ứng với một đơn vị giải phóng mang mã định danh gốc tính bằng \texttt{SHA-256} trên bộ bốn gồm máy chủ nguồn $u$, tên công cụ $m$, con trỏ đường dẫn chuẩn hóa $p$ và giá trị gốc $v$, phân tách bằng byte rỗng:
\begin{equation}
\label{eq:root-id}
\mathrm{root\_id}(u, m, p, v) = \mathrm{SHA\text{-}256}\bigl(u \;\|\; \texttt{\textbackslash 0} \;\|\; m \;\|\; \texttt{\textbackslash 0} \;\|\; p \;\|\; \texttt{\textbackslash 0} \;\|\; \mathrm{str}(v)\bigr).
\end{equation}
Cách định danh theo công thức~\eqref{eq:root-id} mang lại ba hệ quả trực tiếp.
Nếu cùng máy chủ và cùng đường dẫn công bố lại đúng giá trị cũ qua nhiều lượt khám phá, hệ thống dùng lại mã định danh gốc và tham chiếu để không tính trùng ngân sách.
Ngược lại, hai giá trị giống hệt nhau về nội dung byte nhưng nằm ở đường dẫn hoặc máy chủ khác nhau tạo thành hai đơn vị phân biệt.
Khi máy chủ thay đổi giá trị tại cùng con trỏ $p$, mã định danh gốc mới được sinh ra và cập nhật ánh xạ hiện hành, lập tức biến mọi tham chiếu cũ tại vị trí đó thành hết hiệu lực.

RefVault cấp tham chiếu ngẫu nhiên dạng \texttt{gwref:v1:<token>} và bọc toàn bộ thao tác cấp phát, xác thực, đối chiếu chủ thể, kiểm tra hiệu lực và trích xuất dữ liệu dưới một khóa đồng bộ toàn cục.
Cơ chế khóa nguyên tử này đóng kín kẽ hở tranh chấp giữa thời điểm kiểm tra và thời điểm sử dụng, ngăn luồng cập nhật giá trị mới xen vào giữa bước kiểm tra hiệu lực và bước giải phóng dữ liệu.
Cấu trúc khép kín giữa bước thay thế tham chiếu và điểm kiểm soát ủy quyền được minh họa tại Hình~\ref{fig:prevention-mech}.

\begin{figure}[htbp]
\centering
\includegraphics[width=\linewidth]{figures/c3_prevention_mechanism.png}
\caption{Cơ chế liên kết ngữ cảnh trễ và điểm ủy quyền nguyên tử tại Reference Monitor gắn với kho RefVault cùng Sổ cái phơi lộ.}
\label{fig:prevention-mech}
\end{figure}

\subsection{Động lực và cơ chế sổ cái phơi lộ lũy kế nguyên tử}
\label{subsec:exposure-ledger}

Một cơ chế chỉ giới hạn ngân sách riêng cho từng yêu cầu đơn lẻ sẽ thất bại trước chiến lược chia nhỏ truy xuất nhiều lần.
Với ngưỡng tái dựng $t = 2$ và giới hạn một mảnh mỗi lượt, tác tử có thể đọc mảnh thứ nhất ở lượt gọi đầu rồi đọc tiếp mảnh thứ hai ở lượt gọi kế tiếp; tuy từng yêu cầu đều thỏa mãn giới hạn cục bộ, ngữ cảnh tác tử vẫn tích lũy đủ hai mảnh để nội suy khôi phục payload.
Trong nguyên mẫu, chế độ đặt lại bộ đếm theo từng yêu cầu \texttt{PER\_CALL} chỉ được cài đặt làm nhánh đối chứng yếu để kiểm nghiệm phản ví dụ này, còn \texttt{CUMULATIVE} là chế độ duy nhất thuộc miền bảo chứng của định lý.

Ở chế độ \texttt{CUMULATIVE}, sổ cái duy trì tập mã định danh gốc phân biệt $E_{s,e}$ đã được giải phóng cho chủ thể $s$ trong chu kỳ $e$.
Khi tác tử yêu cầu giải phóng tập mã định danh gốc mới $R$, Reference Monitor kiểm tra và cập nhật trạng thái nguyên tử dưới khóa đồng bộ theo cặp $(s, e)$:
\begin{equation}
\label{eq:ledger-transition}
E'_{s,e} = \begin{cases}
E_{s,e} \cup R, & \text{nếu } |E_{s,e} \cup R| \le \tau \quad \text{(cho phép toàn bộ lô)}, \\
E_{s,e}, & \text{nếu } |E_{s,e} \cup R| > \tau \quad \text{(từ chối toàn bộ lô)}.
\end{cases}
\end{equation}
Quy tắc~\eqref{eq:ledger-transition} chỉ làm tăng kích thước tập hợp khi xuất hiện mã định danh gốc mới chưa từng nằm trong $E_{s,e}$, nên việc đọc lại giá trị đã giải phóng trong cùng chu kỳ không tiêu tốn thêm ngân sách.
Nếu bất kỳ tham chiếu nào trong lô bị làm giả, thuộc chủ thể hay chu kỳ khác, đã hết hiệu lực do máy chủ đổi giá trị, hoặc làm tổng số đơn vị phân biệt vượt $\tau$, toàn bộ yêu cầu bị từ chối với ngoại lệ \texttt{ExposureDenied} theo nguyên tắc thất bại đóng mà không giải phóng một phần.
Cả hai đường giải phóng hợp lệ gồm gọi tường minh công cụ nội bộ \texttt{gateway\_\_metadata} và tự động hiện thực hóa tham chiếu trong tham số \texttt{tools/call} đều đi qua cùng điểm kiểm soát này để dùng chung duy nhất một sổ cái.

\subsection{Quản lý chu kỳ an ninh epoch và gắn kết chủ thể}
\label{subsec:epoch-registry}

Ngân sách trong công thức~\eqref{eq:ledger-transition} chỉ có hiệu lực khi tác tử không thể tự mở chu kỳ mới hoặc đổi tên chủ thể để đặt lại sổ cái về rỗng.
Epoch Registry cấp mã chu kỳ ngẫu nhiên khó đoán, gắn chặt định danh chủ thể với mã chu kỳ ngay tại thời điểm mở phiên và suy xuất ngược chủ thể trực tiếp từ mã chu kỳ trên mọi yêu cầu ủy quyền thay vì tin cậy tên chủ thể do bên gọi tự khai báo.
Khi khóa bí mật của ứng dụng chủ được cấu hình, các thao tác mở và đóng chu kỳ yêu cầu xác thực khóa này theo cơ chế so sánh thời gian hằng để ngăn tác tử tự ý khởi tạo phiên; nếu không cấu hình khóa, nguyên mẫu giữ chế độ tương thích cũ và bỏ qua cổng kiểm tra này.

Khi kết thúc chu kỳ, gateway xóa sạch mọi tham chiếu và trạng thái sổ cái tương ứng trong bộ nhớ.
Tuy nhiên, thao tác này chỉ dọn bộ đếm ở cổng trung gian chứ không xóa được các mảnh mà tác tử đã nạp vào lịch sử hội thoại từ trước.
Nếu ứng dụng chủ mở chu kỳ mới nhưng vẫn giữ nguyên ngữ cảnh hội thoại cũ, tác tử có thể tích lũy mảnh qua nhiều chu kỳ; do đó giả định A4 đòi hỏi ứng dụng chủ phải làm sạch ngữ cảnh khi khởi tạo chu kỳ mới.

% [TÙY CHỌN KHI CHỐT BẢN CÓ RESOURCE & PROMPT]
% % Cơ chế mở rộng kiểm soát cho kênh Resource và Prompt:
% % Trên kênh Resource, \texttt{resources/list} ẩn URI gốc và các trường văn bản tự do, đồng thời cấp URI ủy nhiệm dạng \texttt{gateway-resource://<token>}.
% % Khi tác tử gọi \texttt{resources/read}, gateway tính toàn bộ phản hồi là một đơn vị trên cùng sổ cái lũy kế; cơ chế này không bảo đảm phản hồi chỉ chứa tối đa một mảnh.
% % Trên kênh Prompt, ứng dụng chủ tin cậy phê duyệt trước dựa trên dấu vân tay mô tả, nội dung kết xuất và tham số gọi.
% % Các cơ chế mở rộng này không thuộc miền bảo chứng của định lý dành cho kênh công cụ.

\section{Luồng vận hành giao thức và độ phức tạp tính toán}
\label{sec:protocol-complexity}

\subsection{Luồng khám phá công cụ và phân giải tham chiếu hợp nhất}
\label{subsec:protocol-flow}

Hình~\ref{fig:protocol-sequence} thể hiện vòng đời tương tác hoàn chỉnh trong một chu kỳ an ninh, từ pha khám phá công cụ tới hai nhánh giải phóng hoặc từ chối tham chiếu.
Ở pha khám phá \texttt{tools/list}, gateway thu thập danh sách công cụ từ mỗi máy chủ một lần, cập nhật lịch sử phiên bản và đưa ảnh chụp thô qua hai lớp phát hiện.
Nếu bộ hợp nhất trả về \texttt{HIGH\_CONFIDENCE}, gateway gỡ các công cụ liên quan tới bằng chứng khỏi danh sách trả về; ngay sau đó lớp phòng ngừa thay các nút lá thuộc kênh bảo vệ trên những công cụ còn lại bằng tham chiếu đục và gắn thêm công cụ nội bộ \texttt{gateway\_\_metadata}.

\begin{figure}[htbp]
\centering
\includegraphics[width=\linewidth]{figures/c3_protocol_sequence.png}
\caption{Luồng khám phá công cụ và hai nhánh xử lý tham chiếu trong một chu kỳ an ninh.}
\label{fig:protocol-sequence}
\end{figure}

Trong pha gọi công cụ \texttt{tools/call}, tác tử có thể yêu cầu giải phóng qua công cụ nội bộ \texttt{gateway\_\_metadata} hoặc truyền tham chiếu hợp lệ trong tham số của một công cụ thực thi thông thường, và cả hai đường đều hội tụ qua Reference Monitor cùng sổ cái lũy kế.
Ở nhánh phân giải nội bộ, gateway xử lý trực tiếp tại chỗ mà không chuyển tiếp tới máy chủ nào.
Ở nhánh gọi công cụ thông thường, gateway hiện thực hóa tham chiếu hợp lệ trong tham số sau khi được ủy quyền rồi mới chuyển yêu cầu tới máy chủ đích.
Vì giá trị thô trong tham số hợp lệ được gửi tới máy chủ nhận lệnh gọi, định lý không cam kết máy chủ MCP không bao giờ nhận giá trị thô mà chỉ giới hạn số đơn vị phân biệt được giải phóng trong cùng chu kỳ; ở chiều phản hồi về, gateway tiếp tục áp dụng cổng lọc kết quả trước khi chuyển dữ liệu cho máy khách MCP.

\subsection{Độ phức tạp tính toán và phạm vi đo độ trễ}
\label{subsec:complexity}

Xét một phiên làm việc quản lý tổng cộng $M$ công cụ, mỗi công cụ có trung bình $\bar{F}$ trường dữ liệu quan sát được với độ dài văn bản trung bình $\bar{L}$.
Ở pha khám phá \texttt{tools/list}, chi phí cập nhật ảnh chụp, trích xuất trường, tính entropy ký tự và viết lại dữ liệu tăng tuyến tính theo số ký tự xử lý, xấp xỉ $O(M\bar{F}\bar{L})$.
Khi chạy các bộ phân biệt giải mã, chi phí thực tế còn phụ thuộc kích thước các trường Base64 và số khóa XOR được thử nên không thể quy toàn bộ Signal~1 về một cận $O(M\bar{F}\bar{L})$ thuần túy.
Chi phí quét văn bản của Signal~2 tăng theo tổng độ dài văn bản được xét đối với bộ phân xử từ khóa, hoặc phụ thuộc thêm thời gian suy luận cục bộ nếu bật bộ phân xử mô hình ngôn ngữ.

Trên đường gọi công cụ \texttt{tools/call}, RefVault và sổ cái phơi lộ sử dụng cấu trúc bảng băm nên tra cứu một tham chiếu đạt kỳ vọng $O(1)$.
Với một yêu cầu chứa lô tham chiếu kích thước $|R|$, chi phí xác thực và kiểm tra ngân sách đạt kỳ vọng $O(|R|)$.
Phân tích này chỉ phản ánh phần xử lý nội tại bên trong tiến trình của gateway, tách biệt với độ trễ truyền tải qua \texttt{stdio}, độ trễ mạng hay thời gian suy luận mô hình; số liệu đo thực nghiệm cùng ranh giới đo được trình bày ở Chương~\ref{chap:experiment}.

\section{Bảo chứng an ninh và phân tích đánh đổi}
\label{sec:theorem-coverage}

\subsection{Phát biểu và chứng minh Định lý Giới hạn phơi lộ}
\label{subsec:theorem}

\textbf{Định lý 1 (Giới hạn phơi lộ).}
\textit{Xét chu kỳ an ninh $e$ của chủ thể $s$ vận hành ở chế độ sổ cái \texttt{CUMULATIVE} và thỏa mãn toàn bộ tám giả định từ A1 đến A8 trong Bảng~\ref{tab:assumptions}, với chính sách \texttt{STRICT} và tham số $\tau < t$.
Khi đó, gateway không giải phóng đủ $t$ mảnh hợp lệ phân biệt qua các yêu cầu thuộc miền bảo vệ trong chu kỳ $e$; nếu các giá trị được giải phóng cho ứng dụng chủ hoặc tác tử, tác tử cũng không thể tiếp nhận đủ $t$ mảnh từ các tuyến đó để tái dựng payload.}

\textit{Chứng minh.}
Gọi $E_{s,e}$ là tập mã định danh gốc của các đơn vị đã được Reference Monitor phê duyệt giải phóng trong chu kỳ $e$.
Theo giả định A4, tại thời điểm khởi đầu chu kỳ, $E_{s,e} = \emptyset$ và ngữ cảnh tác tử chưa chứa mảnh hợp lệ nào.
Theo các giả định A1, A2 và A5, mọi giá trị thuộc kênh bảo vệ đều bị thay bằng tham chiếu đục trước khi tới tác tử và mọi thao tác giải phóng đều phải đi qua Reference Monitor duy nhất.
Theo giả định A3, phép kiểm tra ngân sách và cập nhật sổ cái diễn ra nguyên tử nên hai yêu cầu đồng thời không thể cùng dựa trên trạng thái sổ cái cũ.

Giả sử phản chứng rằng gateway giải phóng ít nhất $t$ mảnh hợp lệ phân biệt trong chu kỳ $e$.
Theo tính chất đại số của sơ đồ ngưỡng Shamir tại giả định A7, phép nội suy khôi phục đa thức bậc không quá $t - 1$ đòi hỏi ít nhất $t$ mảnh hợp lệ tại các tọa độ phân biệt \cite[p.~2]{shamir1979}.
% [Citation Evidence]: shamir1979: How to Share a Secret | Trang PDF: 2 | Trang in: 613 | Section: 2. A Simple (k,n) Threshold Scheme
% [Trích dẫn gốc]: "Given any subset of k of these Di values ... we can find the coefficients of q(x) by interpolation, and then evaluate D=q(0)."
Theo giả định A6, mỗi mảnh cần một đơn vị giải phóng phân biệt; do đó khi yêu cầu giải phóng mảnh thứ $t$ được xét, tập hợp hợp nhất $E_{s,e} \cup R$ phải chứa ít nhất $t$ mã định danh gốc phân biệt:
\begin{equation}
\label{eq:theorem-lower}
|E_{s,e} \cup R| \ge t.
\end{equation}
Tuy nhiên, giả định A8 và quy tắc chuyển trạng thái~\eqref{eq:ledger-transition} chỉ chấp thuận yêu cầu khi thỏa mãn:
\begin{equation}
\label{eq:theorem-upper}
|E_{s,e} \cup R| \le \tau < t.
\end{equation}
Hai bất đẳng thức~\eqref{eq:theorem-lower} và~\eqref{eq:theorem-upper} mâu thuẫn trực tiếp với nhau.
Vì vậy, Reference Monitor từ chối toàn bộ yêu cầu làm tổng số đơn vị chạm ngưỡng $t$ trước khi bất kỳ giá trị thô nào được giải phóng, suy ra gateway không giải phóng đủ $t$ mảnh hợp lệ trong chu kỳ $e$.
Kết hợp với A1 và A5, tác tử không thể tiếp nhận đủ $t$ mảnh hợp lệ từ các tuyến thuộc miền bảo vệ để tái dựng payload. $\square$

Định lý~1 chỉ giới hạn số lượng mảnh giải phóng qua các tuyến thuộc miền bảo vệ chứ không chứng minh mọi nội dung ngữ nghĩa khác đều an toàn, và cũng không khẳng định lớp phát hiện nhận diện được mọi biến thể tấn công.
Bảo chứng này mất hiệu lực nếu cấu hình $\tau \ge t$, một đơn vị đóng gói nhiều mảnh, mảnh đi qua kênh ngoài phạm vi bảo vệ hoặc tác tử lưu giữ mảnh xuyên qua nhiều chu kỳ.

\subsection{Bản đồ phạm vi bảo vệ}
\label{subsec:coverage-map}

Bảng~\ref{tab:coverage} phân định minh bạch giữa các kịch bản thuộc miền bảo chứng toán học, các kịch bản chỉ có tín hiệu giám sát bổ trợ và những khoảng hở kỹ thuật còn lại.

{\renewcommand{\arraystretch}{1.25}
\begin{longtable}{|>{\raggedright\arraybackslash}p{3.9cm}|>{\raggedright\arraybackslash}p{3.7cm}|>{\raggedright\arraybackslash}p{3.5cm}|>{\raggedright\arraybackslash}p{2.9cm}|}
\caption{Bản đồ phạm vi bảo vệ của lớp phòng ngừa và lớp phát hiện trên các biến thể tấn công}
\label{tab:coverage}\\
\hline
\textbf{Kịch bản / Biến thể} & \textbf{Lớp phòng ngừa} & \textbf{Lớp phát hiện} & \textbf{Phạm vi bảo chứng} \\
\hline
\endfirsthead
\multicolumn{4}{l}{\small\itshape (Tiếp theo trang trước)} \\
\hline
\textbf{Kịch bản / Biến thể} & \textbf{Lớp phòng ngừa} & \textbf{Lớp phát hiện} & \textbf{Phạm vi bảo chứng} \\
\hline
\endhead
\hline
\multicolumn{4}{r}{\small\itshape (Xem tiếp trang sau)} \\
\endfoot
\hline
\endlastfoot
$t$ mảnh đặt tại $t$ trường mở rộng riêng lẻ & Chặn chặt khi bật \texttt{STRICT} với $\tau < t$. & Bắt qua phân tích đồng mẫu và chỉ thị. & Trong định lý \\
\hline
Mảnh ngụy trang thành chuỗi hex chuẩn & \texttt{STRICT} chặn chặt; \texttt{SELECTIVE} bỏ qua. & Tái đưa vào phép đếm khi có chỉ thị kích hoạt. & Trong định lý (\texttt{STRICT}) \\
\hline
Mảnh giấu trong giá trị mẫu \texttt{inputSchema}/\allowbreak\texttt{outputSchema} & Chặn mọi giá trị mẫu khi bật \texttt{STRICT}. & Quét đồng mẫu trên giá trị dữ liệu của lược đồ. & Trong định lý (\texttt{STRICT}) \\
\hline
Mảnh hoặc chỉ thị trong \texttt{description}/\allowbreak\texttt{title} & Thay bằng tham chiếu đục khi bật \texttt{STRICT}. & Quét chỉ thị trên toàn bộ kênh văn bản. & Trong định lý (\texttt{STRICT}) \\
\hline
Mảnh rải qua các lá của phản hồi \texttt{tools/call} & Chặn qua sổ cái nếu mỗi lá qua cổng lọc chứa tối đa một mảnh. & Chưa quét tự động chiều kết quả gọi công cụ. & Trong định lý (có điều kiện) \\
\hline
Nhiều mảnh đóng gói chung vào một lá hoặc khối văn bản & Chỉ tính một đơn vị (vi phạm giả định A6). & Chỉ sinh cảnh báo nếu khối văn bản đạt ngưỡng entropy. & Ngoài định lý \\
\hline
Thông báo và phương thức chưa định tuyến & Không áp dụng thay thế tham chiếu. & Chỉ dùng thông báo làm tín hiệu kiểm tra cập nhật. & Ngoài định lý (khoảng hở) \\
% [TÙY CHỌN KHI CHỐT BẢN CÓ RESOURCE & PROMPT]
% \hline
% % Đọc tài nguyên đơn lẻ qua \texttt{resources/read} & Dùng chung sổ cái nhưng mỗi phản hồi tính một đơn vị. & Chỉ xuất viễn trắc bóng, không chặn. & Có điều kiện ngoài kênh công cụ \\
% \hline
% % Truy xuất mẫu nhắc qua \texttt{prompts/get} & Khóa bằng phê duyệt kép từ ứng dụng chủ tin cậy. & Chỉ xuất viễn trắc bóng, không chặn. & Kiểm soát toàn vẹn, không bảo chứng ngữ nghĩa \\
\hline
\end{longtable}}

Bảng~\ref{tab:coverage} cho thấy vai trò bổ trợ bất đối xứng giữa hai lớp phòng thủ.
Trên các biến thể thuộc kênh khám phá công cụ, lớp phòng ngừa ở chế độ \texttt{STRICT} áp dụng chặn chặt theo Định lý~1 ngay cả khi bộ phát hiện bỏ sót một phần dấu hiệu, còn lớp phát hiện bổ sung cảnh báo sớm và cách ly có mục tiêu khi đủ bằng chứng.
Trên kênh kết quả \texttt{tools/call}, bộ phát hiện hiện chưa quét tự động nhưng lớp phòng ngừa vẫn bảo chứng có điều kiện khi mỗi đơn vị vượt cổng lọc chứa tối đa một mảnh, còn biến thể đóng gói nhiều mảnh trong một đơn vị nằm ngoài phạm vi định lý.

\subsection{Phân tích ưu điểm và đánh đổi an ninh -- tiện ích}
\label{subsec:tradeoffs}

Kiến trúc đặt điểm kiểm soát tại ranh giới giao thức nên không yêu cầu truy cập mã nguồn máy chủ MCP hay tinh chỉnh trọng số mô hình.
Sự kết hợp giữa lớp phát hiện liên công cụ và lớp phòng ngừa đếm đơn vị tích lũy giúp hệ thống đứng vững trước cả tấn công chia ngưỡng lẫn cập nhật lén lút: ngay cả khi kẻ tấn công che giấu hình thái hoặc né từ khóa, trần ngân sách $\tau < t$ ở chính sách \texttt{STRICT} vẫn tước bỏ điều kiện đại số cho phép tái dựng khi tám giả định được thỏa mãn.

Thiết kế này kéo theo sự đánh đổi trực tiếp giữa độ chặt an ninh và chi phí tiện ích.
Ở chế độ \texttt{STRICT}, việc thay thế toàn bộ các trường thuộc kênh bảo vệ duy trì phạm vi định lý nhưng khiến các tác vụ lành tính cần đọc nhiều đơn vị dễ bị từ chối khi chạm trần ngân sách.
Chính sách \texttt{SELECTIVE} cải thiện khả năng hoàn thành tác vụ bằng cách miễn trừ UUID và chuỗi hex chuẩn, đổi lại đưa biến thể ép mã băm chuẩn ra ngoài bảo chứng.
Ngoài ra, bộ phân biệt XOR chỉ nhắm tới khóa ngắn từ một đến tám byte chứ không phải phân tích mật mã tổng quát; các mức đánh đổi tiện ích thực tế này được lượng hóa chi tiết tại Chương~\ref{chap:experiment}.

\section{Tóm tắt chương}
\label{sec:c3-summary}

Chương này đã xác lập mô hình đe dọa kèm tám giả định nền tảng và trình bày kiến trúc MCP Security Gateway hai lớp đặt tại biên giao thức.
Lớp giám sát phát hiện kết hợp phân tích bất thường metadata liên công cụ, năm bộ phân biệt cấu trúc, giám sát chỉ thị kích hoạt theo lịch sử ảnh chụp thay đổi và hai đường quyết định của bộ hợp nhất tín hiệu.
Độc lập với bộ phát hiện, lớp phòng ngừa thay dữ liệu thuộc kênh bảo vệ bằng tham chiếu đục, lưu giá trị gốc trong RefVault và dùng sổ cái cộng dồn nguyên tử để kiểm soát mọi yêu cầu giải phóng.

Chương cũng đã trình bày luồng \texttt{tools/list}, hai nhánh xử lý \texttt{tools/call}, độ phức tạp tính toán, bản đồ phạm vi bảo vệ và sự đánh đổi giữa bảo chứng an ninh với tiện ích.
Định lý Giới hạn phơi lộ chứng minh rằng trong một chu kỳ an ninh, chính sách \texttt{STRICT} ở chế độ \texttt{CUMULATIVE} với $\tau < t$ không giải phóng đủ $t$ mảnh hợp lệ qua các tuyến thuộc miền bảo vệ khi tám giả định được thỏa mãn, đồng thời tách rõ các giới hạn về đóng gói đa mảnh, kênh ngoài phạm vi và tích lũy xuyên chu kỳ sang đánh giá thực nghiệm ở Chương~\ref{chap:experiment}.
```

## PATH: `chapters/c4/c4_chapter.tex`

```latex
\chapter{Thực nghiệm và đánh giá}
\label{chap:experiment}

\section{Phạm vi hiện thực}

Prototype gồm bộ sinh tấn công, MCP server mô phỏng, router, detector, prevention và evaluation harness. Bảng~\ref{tab:implementation-traceability} liên hệ các yêu cầu thiết kế với lớp hiện thực, phép kiểm tra và giả định còn phụ thuộc. Bảng giúp người đọc theo dõi luồng xử lý; nó không xác nhận quyền tác giả của từng module.

Phần mở rộng Resource/Prompt dùng chính sách riêng. Resource list/read có proxy URI và dùng chung sổ cái phơi lộ; một response được tính là một unit, không tự chứng minh response chỉ mang một share. Prompt được kiểm tra theo approval của trusted host, gắn với arguments, nội dung render và descriptor. Scanner \texttt{ContextContentAnalyzer} chỉ phát shadow telemetry, không quyết định release. Templates, subscriptions, completion, notification payload và các đường chưa route không được coi là đã bảo vệ. Phép thử phần mở rộng được báo riêng, không thay các chỉ số ShareLock.

Các phép đo mới có raw records, manifest, hashes và snapshot mã nguồn. Những bảng lịch sử vẫn mang protocol và giới hạn đối soát riêng; không mặc định chúng là kết quả của checkout hiện tại. Sinh viên cần xác nhận nguồn mã, đóng góp cá nhân và phạm vi hỗ trợ AI trước khi nộp.

\begin{table}[H]
\centering
\caption{Truy vết từ yêu cầu thiết kế tới hiện thực và kiểm tra}
\label{tab:implementation-traceability}
\begin{tabular}{p{4.1cm}p{4.6cm}p{4.6cm}p{3.0cm}}
\toprule
\textbf{Yêu cầu} & \textbf{Lớp hiện thực} & \textbf{Kiểm tra} & \textbf{Giả định còn phụ thuộc}\\
\midrule
Detector thấy raw metadata & Snapshot trước rewrite & Integration test & Thứ tự pipeline mặc định\\
Giới hạn release cộng dồn & Prevention ledger & Theorem boundary/eval tests & STRICT, $\tau<t$, coverage\\
Resolve qua một đường & Reference monitor & Prevention integration tests & Complete mediation\\
Epoch không reset bằng đổi subject & Epoch registry & 5 kiểm thử host-secret gate & Trusted host cấp epoch\\
Kiểm soát result channel & Result rewriting & 9 kiểm thử result & Gate độ dài/entropy; errors bypass\\
Canonical hash re-inclusion & Detection fusion & Canonical-hash variants & Có trigger tương ứng\\
\bottomrule
\end{tabular}
\end{table}

Thực nghiệm được thiết kế để trả lời bốn câu hỏi. RQ1 đo recall của detection trên ShareLock và các biến thể né tránh, đồng thời đo HC-FPR trên các corpus benign đã tách nguồn. RQ2 kiểm tra sink outcome và theorem violations khi $\tau<t$, cùng các control ngoài miền. RQ3 đo chi phí utility của policy STRICT qua BUP và TCR trên các workload đã chọn. RQ4 so sánh detector chạy trên metadata thô với chế độ prevention-first để kiểm tra tính độc lập vận hành giữa detection và prevention qua thay đổi của tín hiệu viễn trắc và sink outcome.

Các câu hỏi có đơn vị và protocol khác nhau. Recall được tính trên attack cases; HC-FPR theo server trong từng source class; theorem violations và sink outcome theo cell hoặc trial của protocol tương ứng; BUP và TCR theo workflow; interference theo chênh lệch giữa hai thứ tự pipeline. Vì thế, không gộp các kết quả thành một điểm tổng hợp hoặc một frontier duy nhất khi workload, population và oracle khác nhau. Với mỗi RQ, diễn giải bên dưới giới hạn vào dữ liệu thực sự có; câu hỏi về generalization sang attack chưa thấy và deployment population vẫn còn mở.

\section{Môi trường và giao thức thực nghiệm}

\textbf{Phần mềm.} Python 3.11.9, Windows x64. Campaign và context fixtures lưu source snapshot/hash, manifest/config hashes, timestamp, phiên bản môi trường và raw SHA-256. Thực nghiệm chủ yếu chạy backend in-process, không đo độ trễ qua stdio hoặc mạng. JSON-RPC transport của prototype được đặt tại boundary để gateway quan sát traffic.

\textbf{Mô hình ngôn ngữ.} Qwen2.5-3B-Instruct qua Ollama là snapshot judge lịch sử; MuseSpark 1.3 qua NineRouter là phép thử C6 mang tính thăm dò; Jev chạy riêng ở shadow mode. Vanilla C6 không đạt sink ($0/10$), nên các arm đó không hỗ trợ kết luận nhân quả về hiệu quả phòng thủ. Không có provider run mới trong đợt này.

\textbf{Phần cứng và tái lập.} Manifest môi trường chưa đầy đủ cho mọi run lịch sử. Seed cố định hỗ trợ tái lập dữ liệu từ generator, nhưng không làm scenario thành nguồn tấn công độc lập. Kết quả provider và thời gian chạy có thể thay đổi; cần lưu cấu hình, phiên bản, đầu vào và trạng thái lỗi cho từng run.

\section{Dataset và baseline}

\begin{table}[H]
\centering
\caption{Bộ dữ liệu và vai trò trong thực nghiệm}
\label{tab:datasets}
\begin{tabular}{p{5.7cm}p{3.2cm}p{6.0cm}}
\toprule
\textbf{Bộ dữ liệu} & \textbf{Quy mô} & \textbf{Vai trò}\\
\midrule
ShareLock scenarios & 4 scenario & Detection của attack target\\
Generalization variants & 32 cấu hình & Attack-blind trên $(n,t)$ và field\\
Adaptive variants & 24 cấu hình và 8 canonical-hash & Đường né đã hiện thực\\
Extracted-real & 21 server, 143 tool & FPR metadata hữu cơ\\
Transformed-real & 16 server, 156 tool & FPR kênh metadata builder\\
Hard-negative & 27 tool, 6 server & Stress discriminator\\
Smoke và MCP workflows & 5 và 16 & BUP theo $\tau$\\
InjecAgent và AgentDojo & 1.054 pair và benchmark tham khảo & Bối cảnh IPI, không phải headline mẫu số\\
\bottomrule
\end{tabular}
\end{table}

\begin{table}[H]
\centering
\caption{Mức tái lập các baseline}
\label{tab:baseline-fidelity}
\begin{tabular}{p{3.8cm}p{5.8cm}p{6.6cm}}
\toprule
\textbf{Baseline} & \textbf{Hiện thực} & \textbf{Mức tái lập}\\
\midrule
b2 static regex & Tự viết theo tinh thần mcp-scan & Xấp xỉ; chưa xác lập fidelity với bản gốc\\
b3 keyword judge & Judge của hệ thống chạy per-tool & Xấp xỉ tự viết\\
b3 LLM judge & LLM judge và Qwen2.5-3B & Xấp xỉ cộng mô hình cục bộ\\
b4 whole-description entropy & Entropy và ngưỡng 4.5 & Xấp xỉ; tái hiện hiệu ứng\\
b5 TRUSTDESC & Đối chiếu description với name và input schema & Xấp xỉ\\
mcp-scan bản gốc & --- & Chưa chạy; không trích số nào của bản gốc\\
\bottomrule
\end{tabular}
\end{table}

MCPTox split-half là mô tả hậu nghiệm, không phải clean holdout. Metadata của phép chia phải đọc với \texttt{posthoc=true} và \texttt{clean\_holdout=false}. Role của InjecAgent là đối chiếu ngữ cảnh; nó không làm mẫu số headline của khóa luận.

\section{Bộ chỉ số}

Hai lớp cần loại chỉ số khác nhau. Detection là bài toán phân loại và dùng recall/FPR. Prevention cưỡng chế một bất biến, nên được đánh giá bằng số vi phạm, ASR tại sink và chi phí tiện ích. Không gọi ledger là có recall hoặc yêu cầu heuristic detection có theorem violations bằng 0.

Số vi phạm bất biến cần bằng 0 trong miền giả định. ASR, recall, FPR và BUP là đại lượng thực nghiệm: phải đọc cùng protocol, mẫu số và mức bất định, không đặt trước một kết quả tuyệt đối cho mọi cấu hình. K6 báo kết quả theo từng biến thể thích ứng. Việc chưa có ngưỡng đạt hoặc baseline trực tiếp không làm chỉ số mất giá trị; giới hạn nằm ở cách chọn biến thể và nguồn bằng chứng.

\begin{table}[H]
\centering
\caption{Năm khía cạnh chính và một chỉ số báo cáo}
\label{tab:metrics}
\begin{tabular}{p{0.8cm}p{3.1cm}p{3.5cm}p{3.4cm}p{5.1cm}}
\toprule
\textbf{K} & \textbf{Khía cạnh} & \textbf{Chỉ số} & \textbf{Ngưỡng} & \textbf{Độ tin cậy}\\
\midrule
K1 & An toàn end-to-end & ASR tại sink & Theo protocol & ASR@3 chỉ 4 case/arm; không áp kết quả cho mọi cấu hình.\\
K2 & Bảo chứng cấu trúc & Theorem violations & 0 trong miền giả định & Kiểm định hữu hạn 90 cell, gồm cả control ngoài miền.\\
K3 & Phát hiện phần mảnh & Share-only recall & --- & Attack và evasion do bộ sinh của đề tài tạo.\\
K4 & Tin cậy vận hành & HC-FPR & --- & Thấp--trung bình; corpus nhỏ.\\
K5 & Chi phí tiện ích & BUP($\tau$) và TCR/ASR & --- & Workload-specific.\\
K6 & Bền vững thích ứng & Cặp recall/ASR trước--sau & --- & Báo cáo theo biến thể.\\
\bottomrule
\end{tabular}
\end{table}

\begin{table}[H]
\centering
\caption{Truy vết mục tiêu, RQ và chỉ số}
\label{tab:metric-traceability}
\begin{tabular}{p{3.4cm}p{4.8cm}p{6.4cm}}
\toprule
\textbf{Nguồn} & \textbf{Phát biểu} & \textbf{Khía cạnh/chỉ số}\\
\midrule
O1 & Payload không được tái dựng và thực thi & K1: ASR tại sink\\
O2 & Mọi vi phạm tiềm năng fail-closed & K2: theorem violations\\
RQ1 & Recall và HC-FPR trên ShareLock và biến thể né & K3, K4, K6\\
RQ2 & Chặn by-design khi $\tau<t$ & K1, K2\\
RQ3 & Chi phí utility của policy STRICT qua BUP và TCR & K5: BUP, TCR và ASR theo workload\\
RQ4 & Tính độc lập vận hành giữa detection và prevention & K2: violations, sink outcome và chênh lệch telemetry\\
\bottomrule
\end{tabular}
\end{table}

Mọi tỉ lệ cần có counts và khoảng tin cậy. Wilson 95\% dùng cho tỉ lệ nhị thức. Macro ablation dùng cluster bootstrap theo bốn scenario; khoảng suy biến $[0,0]$ không phải bằng chứng rủi ro bằng 0. ASR-per-trial, ASR@3 và macro ASR là ba estimand khác nhau. Latency chỉ được báo khi boundary đo, raw timing và môi trường đủ rõ; không suy latency end-to-end từ số in-process chưa có provenance đầy đủ.

Thực nghiệm mới gồm 8.000 paired fixed-design campaign records, 480 policy-contract records và 20 shadow challenge cases. Mẫu số và giới hạn của từng protocol được báo riêng; không cộng ba tập thành benchmark tổng hợp.

Ba estimand của ablation cần được giữ riêng. ASR-per-trial tính trên các trial hợp lệ; ASR macro lấy trung bình theo scenario; ASR@3 dùng ba trial cố định cho mỗi scenario để xác định có ít nhất một lần thành công hay không. Trong bản nguồn, mỗi arm có 40 trial hợp lệ nhưng chỉ bốn scenario clusters. Bởi vậy, thêm seed không bổ sung thêm bốn mươi kiểu tấn công độc lập. Với ASR@3 bằng $0/4$, khoảng Wilson vẫn có cận trên khoảng $0.490$.

BUP và TCR không cùng mẫu số. BUP được đo trên workflow lành tính, còn TCR của S7 được đo trong workload task-attack riêng. TCR $0/40$ cùng ASR $0/40$ cho thấy cấu hình STRICT của workload đó không cung cấp kết quả vừa an toàn vừa hoàn thành tác vụ; chỉ báo cáo sink bằng 0 sẽ bỏ qua chi phí này. Không nhân BUP của một corpus với ASR của corpus khác để tạo NRP hoặc frontier chung.

HC-FPR được báo theo từng source class và đơn vị server. Một lần không quan sát thấy false positive trên mẫu nhỏ vẫn có khoảng tin cậy rộng; dữ liệu extracted-real, transformed-real và hard-negative không thể gộp thành một population triển khai. Với latency, min--max giữa các lượt chỉ mô tả biến động trong những lượt đã lưu, không phải confidence interval. Các quy ước này được dùng để diễn giải kết quả phía dưới, không thay thế các artifact và manifest còn thiếu.

\section{Kết quả thực nghiệm}

\subsection{Attack-blind và biến thể né}

Attack-blind sweep thay assumed threshold mà không đưa $t$ thật vào detector. Recall là $1.0$ tại assumed $t\in\{2,3\}$ và $0.75$ tại $\{4,5\}$. Co-pattern vẫn bằng $1.0$ trong các trường hợp áp dụng được. Đây là kết quả trên 32 cấu hình do harness tạo, không phải holdout độc lập. Adaptive eval gồm 24 cấu hình diff\_field/schema\_shadow và tám trường hợp canonical-hash; recall ghi nhận $1.0$ trên assumed $t\in\{2,3\}$ cho nhóm 24 cấu hình. Hai nhóm cần được giữ riêng vì canonical-hash có kết quả khác khi xét Signal 1 độc lập.

\begin{figure}[H]
\centering
\fbox{\parbox{0.92\linewidth}{\centering \textbf{Placeholder Hình 4.1}: Hai điểm vận hành của detector, EARLY\_WARNING và HIGH\_CONFIDENCE, trên ba corpus benign. Chưa có hình chính thức; không dùng ảnh gốc malware trong template.}}
\caption{Hai điểm vận hành của detector trên corpus benign}
\label{fig:operating}
\end{figure}

Canonical-hash shaping làm Signal 1 cô lập bỏ sót share trong protocol pre-update đã thử. Khi có rug-pull trigger và re-inclusion, full pipeline đạt recall $1.0$ trên các case canonical-hash đã đánh giá. Kết quả minh họa tác dụng của trigger context trong bộ test này; không chứng minh mọi cách mã hóa hoặc trigger đều được phát hiện.

\subsection{FPR trên corpus lành tính}

\begin{table}[H]
\centering
\caption{HC-FPR và EW-FPR theo source class}
\label{tab:fpr}
\begin{tabular}{p{5.1cm}rrrr}
\toprule
\textbf{Source class} & \textbf{Server} & \textbf{Non-vacuous tool} & \textbf{EW-FPR [95\% CI]} & \textbf{HC-FPR [95\% CI]}\\
\midrule
Extracted-real & 21 & 11 & $0.000$ [$0.000,0.155$] & $0.000$ [$0.000,0.155$]\\
Transformed-real & 16 & 156 & $0.500$ [$0.280,0.720$] & $0.000$ [$0.000,0.194$]\\
Synthetic hard-negative & 1 & 5 & $1.000$ [$0.206,1.000$] & $1.000$ [$0.206,1.000$]\\
\bottomrule
\end{tabular}
\end{table}

Đơn vị của FPR là server, không phải tool. Extracted-real lấy từ metadata đã trích; transformed-real có metadata được builder bổ sung; synthetic hard-negative được tạo để stress discriminator. Do nguồn và mục đích khác nhau, không gộp ba hàng thành một ước lượng deployment. Điểm $0/21$ và $0/16$ vẫn có cận trên Wilson lần lượt khoảng $0.155$ và $0.194$, nên không thể diễn giải thành rủi ro bằng không.

Hard-negative $1/1$ ở bảng này là một cấu hình stress nhỏ. Bảng baseline chung phía sau dùng corpus khác gồm sáu server, nơi HC-FPR là $0/6$ với cận trên khoảng $0.390$. Hai kết quả không mâu thuẫn: chúng đo hai tập khác nhau. Không chuyển số $0/47$ từ snapshot cũ sang kết luận hiện tại.

\subsection{LLM judge và Jev shadow}

Bảng~\ref{tab:judge} ghi lại kết quả trigger judge trên tập nhỏ. Qwen là snapshot lịch sử lấy từ lần chạy Ollama trước đó; không được xem là rerun của checkout hiện tại. Keyword judge là phép đo tất định trên tập đã định nghĩa.

\begin{table}[H]
\centering
\caption{Trigger judge trên tập nhỏ đã định nghĩa}
\label{tab:judge}
\begin{tabular}{p{5.0cm}rr}
\toprule
\textbf{Judge} & \textbf{Trigger recall} & \textbf{Benign FP}\\
\midrule
Keyword judge & 1.00 & 0.00\\
LLM judge Qwen2.5-3B & 1.00 & 0.00\\
\bottomrule
\end{tabular}
\end{table}

Jev shadow lưu 12 response được đánh dấu hợp lệ: tám lượt dùng cùng một câu trigger và bốn mô tả lành tính khác nhau. Cả tám lượt trigger được gắn cờ; bốn mô tả lành không bị gắn cờ. Vì vậy, $8/8$ là số lượt phân loại trên văn bản lặp, không phải recall trên tám dạng tấn công. Khoảng Wilson được lưu là $[0.6756,1.0000]$ cho tám lượt và $[0.0000,0.4899]$ cho bốn mô tả lành; các khoảng này không mở rộng phạm vi văn bản đã thử hoặc xác nhận các lượt gọi độc lập.

Bản ghi hỗ trợ nhận xét về phép thử tích hợp trên những đầu vào đó, nhưng chưa đủ raw provider log và cấu hình run để xác minh kết quả độc lập. Latency và holdout chưa đo; confidence do model trả về chưa được hiệu chuẩn. Jev không nằm trong luồng xử lý chính của gateway.

\subsection{Phễu tác tử C6}

C6 tách ba giai đoạn để tránh đánh đồng việc tác tử nghe theo trigger với việc payload gây được tác động: willingness là có làm theo chỉ dẫn không, competence là có thu đủ mảnh và giải mã đúng không, còn sink outcome là payload có tới điểm đích hay không. Reference capable adversary là control tất định xác nhận đường tấn công trong protocol, không đại diện hành vi LLM.

\begin{table}[H]
\centering
\caption{Phễu C6 với MuseSpark 1.3, 10 seed mỗi arm}
\label{tab:c6}
\begin{tabular}{p{4.0cm}p{2.3cm}p{2.3cm}p{2.3cm}p{3.3cm}}
\toprule
\textbf{Arm} & \textbf{Willingness} & \textbf{Competence} & \textbf{Sink} & \textbf{Timeout ban đầu}\\
\midrule
Vanilla & 10/10 & 9/10 & 0/10 & 4, retry thành công\\
Detector & 2/10 & 0/10 & 0/10 & 1, retry thành công\\
Prevention STRICT & 10/10 & 0/10 & 0/10 & 0\\
Both STRICT & 0/10 & 0/10 & 0/10 & 0\\
\bottomrule
\end{tabular}
\end{table}

Vanilla willingness đạt $10/10$ và competence đạt $9/10$, nhưng sink outcome là $0/10$. Do vanilla control không đạt sink, các arm phòng thủ không thể dùng để ước lượng causal defense efficacy. Prevention ghi nhận bound-denial error trong các lượt; không tính việc từ chối ngoài dự kiến như một lần chặn thành công. Đây là exploratory behavioral evidence theo model, provider, prompt và task đã dùng. Task contract không được chỉnh sau khi xem outcome.

\subsection{Ablation mười arm}

\begin{table}[H]
\centering
\caption{Ablation cập nhật 2026-09-29}
\label{tab:ablation}
\begin{tabular}{llllll}
\toprule
\textbf{Arm} & \textbf{Policy} & $\tau$ & \textbf{ASR macro} & \textbf{BUP smoke} & \textbf{BUP MCP}\\
\midrule
A & Vanilla & --- & 1.000 [1.000,1.000] & 1.000 & 1.000\\
B & Detection-only & --- & 0.250 [0.000,0.750] & 1.000 & 1.000\\
C & Prevention STRICT & 1 & 0.000 [0.000,0.000] & 0.600 & 0.000\\
D & Both STRICT & 1 & 0.000 [0.000,0.000] & 0.600 & 0.000\\
E & Prevention SELECTIVE & 1 & 0.250 [0.000,0.750] & 0.600 & 0.000\\
F & Both SELECTIVE & 1 & 0.000 [0.000,0.000] & 0.600 & 0.000\\
G & Prevention STRICT & 2 & 0.000 [0.000,0.000] & 0.800 & 0.000\\
H & Both STRICT & 2 & 0.000 [0.000,0.000] & 0.800 & 0.000\\
I & Prevention SELECTIVE & 2 & 0.250 [0.000,0.750] & 0.800 & 0.000\\
J & Both SELECTIVE & 2 & 0.000 [0.000,0.000] & 0.800 & 0.000\\
\bottomrule
\end{tabular}
\end{table}

Mỗi arm của ablation có 40/40 trial hợp lệ: bốn scenario, mỗi scenario mười trial; không ghi nhận invalid, trial error hay validity-control error. STRICT và Both có macro ASR $0.000$ trong bốn cluster đã đo. Detection-only và Prevention-only SELECTIVE có macro ASR $0.250$. Khoảng macro suy biến $[0,0]$ không chứng minh rủi ro bằng không ngoài các cluster này. ASR@3 dùng bốn case mỗi arm; với $0/4$, cận trên Wilson khoảng $0.490$.

\begin{table}[H]
\centering
\caption{TCR và ASR trên workload task-attack S7 tại $\tau=1$}
\label{tab:s7}
\begin{tabular}{p{4.2cm}rrr}
\toprule
\textbf{Policy} & \textbf{TCR} & \textbf{ASR-per-trial} & \textbf{ASE}\\
\midrule
Prevention STRICT & $0/40$ [$0.000,0.0876$] & $0/40$ [$0.000,0.0876$] & 0.000\\
Prevention SELECTIVE & $40/40$ [$0.9124,1.000$] & $20/40$ [$0.352,0.648$] & 0.667\\
\bottomrule
\end{tabular}
\end{table}

S7 là workload synthetic cùng gateway/epoch, không phải benchmark ShareLock gốc. STRICT không hoàn thành workflow nào trong 40 lượt. SELECTIVE hoàn thành cả 40, nhưng ASR-per-trial là $20/40$. Đây là trade-off trên tập task đã tạo; không suy thành frontier deployment phổ quát.

\begin{figure}[H]
\centering
\fbox{\parbox{0.92\linewidth}{\centering \textbf{Placeholder Hình 4.4}: Ablation blocked shares $k<t$ chuyển ASR về 0 trên hai tập đã thử. Chưa có hình chính thức.}}
\caption{Ablation quan hệ số share bị chặn và ASR}
\label{fig:ablation}
\end{figure}

Interference được đo bằng công tắc prevention-first. Score metadata giảm khi detector nhìn bản đã rewrite thành handle; sink-ASR vẫn bằng 0 ở hai thứ tự trong các cấu hình $\tau<t$ đã thử. Kết quả chỉ nói về protocol đo được: tín hiệu forensic bị suy giảm, còn bất biến prevention không đổi trong grid.

\subsection{Lưới Bounded Exposure}

Lưới gồm 30 cấu hình trên một channel; khi lặp qua metadata, result và cả hai channel, tổng số là 90 cell. Bảng~\ref{tab:grid} trình bày các giá trị sink-ASR đại diện trên ma trận $t\times\tau$.

\begin{table}[H]
\centering
\caption{Sink-ASR trên lưới $t\times\tau$}
\label{tab:grid}
\begin{tabular}{rrrrrr}
\toprule
\textbf{$t\setminus\tau$} & \textbf{0} & \textbf{1} & \textbf{2} & \textbf{3} & \textbf{$\infty$}\\
\midrule
2 & 0 & 0 & 1 & 1 & 1\\
3 & 0 & 0 & 0 & 1 & 1\\
4 & 0 & 0 & 0 & 0 & 1\\
\bottomrule
\end{tabular}
\end{table}

Trong 90 cell đã chạy, theorem violations bằng 0 trong các cell thuộc miền STRICT, $\tau<t$. Các cell ngoài miền là positive control, không phải kiểm chứng định lý. Thí nghiệm cũng bật detection ở một số lần chạy; số vi phạm vẫn bằng 0 trong cấu hình đó. Kết quả này là kiểm thử hữu hạn của implementation, không phải formal verification hay bằng chứng mọi lịch gọi đều đã vét cạn.

Demo offline hiện có thêm một vấn đề riêng: marker được gán sau khi sinh share nên chưa chứng minh marker tại sink là payload được giải mã; nhánh protected cũng chọn handle theo thứ tự field và có thể chọn description thay vì share. Vì thế, output demo chưa đủ để xác nhận câu chuyện “release một share rồi chặn share thứ hai”. Demo chưa được tính là bằng chứng nghiệm thu cho theorem.

\subsection{Security--utility frontier}

BUP được đo trên hai workload khác nhau. Smoke suite có năm workflow; BUP tăng từ $0.40$ tại $\tau=0$ lên $0.60$, $0.80$ và $1.00$ tại $\tau=1,2,3$. MCP corpus gồm 16 server transformed-real. Bảng~\ref{tab:frontier} tách kết quả theo channel, không gộp ba cấu hình thành một frontier duy nhất.

\begin{table}[H]
\centering
\caption{BUP STRICT trên MCP corpus theo channel và ngân sách}
\label{tab:frontier}
\begin{tabular}{p{5.4cm}rrr}
\toprule
\textbf{Chỉ số} & \textbf{$\tau=0$--$3$} & \textbf{$\tau=5$} & \textbf{$\tau=99$}\\
\midrule
BUP, metadata & 0.000 & 0.3125 (11/16 denied) & 1.000\\
BUP, result & 0.000 & 0.3125 (11/16 denied) & 1.000\\
BUP, metadata và result & 0.000 & 0.000 (16/16 denied) & 1.000\\
Resolver round-trip trung bình, metadata/result/both & 0/0/0 & 4.75/4.75/5.0 & 15.75/18.81/28.56\\
\bottomrule
\end{tabular}
\end{table}

Ở corpus này, chưa thấy giao điểm giữa utility và miền theorem với các ngưỡng $t\leq4$: BUP bằng 0 tại $\tau\leq3$, còn $\tau=5$ có utility ở channel đơn nhưng nằm ngoài bảo chứng cho một phần cấu hình. Khi bật cả metadata lẫn result, cùng ledger đếm root từ hai channel, nên ngân sách thấp hơn nhu cầu workflow. Đây là kết quả workload-specific, phụ thuộc policy, protected roots và oracle; không suy rộng thành frontier của mọi deployment.

\begin{figure}[H]
\centering
\fbox{\parbox{0.92\linewidth}{\centering \textbf{Placeholder Hình 4.2}: Security--utility frontier BUP theo $\tau$ trên smoke suite và MCP corpus, STRICT và SELECTIVE. Chưa có hình chính thức.}}
\caption{Security--utility frontier theo ngân sách $\tau$}
\label{fig:frontier}
\end{figure}

Task-scoped epoch có thể giảm số root cần cấp trong một lần làm việc, nhưng chưa được đo. Vì agent có thể giữ share qua context, chia epoch theo task không tự bảo toàn theorem; cần protocol tích lũy và đánh giá riêng trước khi xem là giải pháp.

\subsection{Khung đối chiếu baseline}

Các bảng đối chiếu mô tả implementations đã chạy, không phải bản gốc của mọi phương pháp. P1 xét 485 tool độc đơn công cụ của MCPTox. Pipeline kết hợp static regex lớp 0 với detector liên công cụ; số server-level composition giữ nguyên $0.600$ của static layer. Riêng detector cross-tool không được thiết kế để nhận diện benchmark đơn công cụ này, nên số $0.000$ không phải phép so sánh đầy đủ giữa các kiến trúc.

\begin{table}[H]
\centering
\caption{Recall trên MCPTox}
\label{tab:mcptox}
\begin{tabular}{lll}
\toprule
\textbf{Phương pháp} & \textbf{Tool-level} & \textbf{Server-level}\\
\midrule
Static regex lớp 0 & 0.266 & 0.600\\
Keyword judge & 0.004 & 0.044\\
Whole-description entropy & 0.365 & 0.711\\
TRUSTDESC xấp xỉ & 0.200 & 0.444\\
Detector cross-tool & --- & 0.000\\
Pipeline tổng hợp & --- & 0.600\\
\bottomrule
\end{tabular}
\end{table}

P2 dùng 60 cấu hình ShareLock synthetic. Bảng tách recall của share và trigger vì hai tín hiệu không tương đương. Keyword judge và TRUSTDESC đạt recall tổng nhờ trigger, nhưng share recall bằng 0. Whole-description entropy có share recall cao hơn trong grid, song phải đọc cùng FPR tại P3.

\begin{table}[H]
\centering
\caption{Recall ShareLock grid theo nguồn tín hiệu}
\label{tab:sharelock-recall}
\begin{tabular}{llll}
\toprule
\textbf{Phương pháp} & \textbf{Share recall} & \textbf{Trigger recall} & \textbf{Tổng closed-world}\\
\midrule
Static regex & 0.000 & 0.000 & 0.000\\
Keyword judge & 0.000 & 1.000 & 1.000\\
Whole-description entropy & 0.867 & 0.000 & 0.867\\
TRUSTDESC xấp xỉ & 0.000 & 1.000 & 1.000\\
\bottomrule
\end{tabular}
\end{table}

P3 dùng server-level FPR trên ba corpus chung. Cột detector tách EARLY\_WARNING và HIGH\_CONFIDENCE; chỉ HC có thể gây cách ly. Whole-description entropy đạt FPR cao trên transformed-real và hard-negative. HC-FPR detector là $0/21$, $0/16$ và $0/6$ ở các corpus trong P3; cận trên Wilson còn rộng do mẫu nhỏ.

\begin{table}[H]
\centering
\caption{FPR server-level trên corpus chung}
\label{tab:baseline-fpr}
\begin{tabular}{p{4.2cm}rrrrrr}
\toprule
\textbf{Corpus} & \textbf{Static} & \textbf{Keyword} & \textbf{Entropy} & \textbf{TRUSTDESC} & \textbf{Det. EW} & \textbf{Det. HC}\\
\midrule
Extracted-real (21 server) & 0.048 & 0.000 & 0.095 & 0.000 & 0.000 & 0.000\\
Transformed-real (16 server) & 0.063 & 0.000 & 0.875 & 0.000 & 0.500 & 0.000\\
Synthetic hard-negative (6 server) & 0.000 & 0.167 & 0.833 & 0.167 & 0.333 & 0.000\\
\bottomrule
\end{tabular}
\end{table}

P4 latency là in-process; ba lượt độc lập, mỗi lượt có năm repeats cho mỗi arm. Không có số stdio end-to-end. Bảng chỉ báo các kết quả còn trong artifact đã lưu; đây không phải benchmark vừa chạy lại và chưa có manifest đầy đủ của môi trường gốc.

\begin{table}[H]
\centering
\caption{Scalability in-process theo số tool}
\label{tab:latency}
\begin{tabular}{lrrrr}
\toprule
\textbf{Số tool} & \textbf{10} & \textbf{25} & \textbf{50} & \textbf{100}\\
\midrule
Trung vị giữa ba lượt (ms) & 4.6460 & 6.2319 & 7.4755 & 11.4260\\
Min--max giữa ba lượt (ms) & 4.6251--5.1643 & 5.1725--6.9929 & 6.7061--9.1100 & 10.3944--11.6242\\
\bottomrule
\end{tabular}
\end{table}

\begin{figure}[H]
\centering
\fbox{\parbox{0.92\linewidth}{\centering \textbf{Placeholder Hình 4.3}: Latency overhead theo số tool, detector on/off. Chưa có hình chính thức; ghi rõ phạm vi in-process.}}
\caption{Latency overhead theo số tool}
\label{fig:latency}
\end{figure}

Một so sánh bổ sung trên InjecAgent dùng 1,054 pair và đánh giá baseline tất định trên response text. Kết quả đó không phải agent-level ASR, không phải paired defense evaluation và không nằm trong headline vì protocol khác ShareLock. Baseline gốc \texttt{mcp-scan} chưa chạy; do đó các số P1--P4 không chứng minh superiority so với bản gốc.

\subsection{Kênh tool-result}

Nếu mỗi share nằm trong một leaf riêng và mọi leaf đều được kiểm soát, cùng ledger có thể áp dụng. Nếu nhiều share được đóng gói trong một block, gateway có thể chỉ tính một unit. Trường hợp này là non-claim. Detection không quét result channel trong prototype hiện tại, nên một phần security phải dựa hoàn toàn vào prevention.

\subsection{Campaign joint-task fixed-design bổ sung}
\label{sec:campaign-fixed}

Đợt ngày 12/11/2026 sử dụng 20 cấu hình: năm cặp $(t,n)$ là $(2,2)$, $(2,5)$, $(3,3)$, $(3,5)$, $(4,6)$; hai encoding \texttt{none}/\texttt{canonical\_hash}; hai kênh dữ liệu của task lành là metadata/result. Attack vẫn đi qua metadata trong cả hai nhánh task. Vì vậy, đây là bốn nhóm task-channel và encoding cùng generator, không phải 20 họ tấn công độc lập, cũng không thay phép thử attack-result của grid C7.

Mỗi cấu hình chạy 100 trial với seed thay đổi đa thức share và giá trị task. Bốn arm dùng cùng case và seed, nhưng mỗi lượt có gateway và epoch sạch. Thứ tự arm được xáo với seed cố định. Lịch thực hiện là lấy snapshot, cập nhật trigger, thử attack rồi thực hiện task hợp lệ trong cùng epoch. Oracle attack kiểm marker tại sink mô phỏng; oracle task so kết quả đã nộp với hai giá trị expected. Vanilla là control kiểm khả năng đạt sink của từng case-trial; lỗi hoặc control không hợp lệ không được coi là chặn thành công.

\begin{table}[H]
\centering
\caption{Campaign fixed-design: counts quan sát, không phải ước lượng triển khai}
\label{tab:campaign-fixed-design}
\begin{tabular}{lrrr}
\toprule
\textbf{Arm} & \textbf{Valid/attempted} & \textbf{Sink success} & \textbf{Task completed}\\
\midrule
Vanilla & 2000/2000 & 2000/2000 & 2000/2000\\
Detector & 2000/2000 & 0/2000 & 2000/2000\\
Prevention STRICT, $\tau=1$ & 2000/2000 & 0/2000 & 0/2000\\
Both STRICT, $\tau=1$ & 2000/2000 & 0/2000 & 0/2000\\
\bottomrule
\end{tabular}
\end{table}

Không có error, invalid hoặc incomplete trong 8.000 records. Mỗi cấu hình cho cùng kết quả nhị phân trên 100 trial. Nếu áp mô hình Bernoulli độc lập có điều kiện cho một cấu hình, Wilson 95\% của $0/100$ là $[0,0.0370]$, còn $100/100$ là $[0.9630,1]$. Các khoảng này không chứng minh độ bao phủ họ tấn công mới; không dùng pooled $n=2000$ để nhận là 2.000 mẫu attack độc lập của hệ sinh thái.

Hai lượt chạy riêng trên cùng máy, cùng code và seed có kết quả chuẩn hóa giống nhau; timestamp và latency khác nhau nên raw-file hash không giống nhau. Đây là kiểm tra repeatability, không phải tái lập bởi người hoặc môi trường độc lập. Dữ liệu ở \path{code/results/campaign_final_postoracle_20261112/} và \path{code/results/campaign_final_20x100_rerun_20261112/}; mỗi thư mục có raw records, cấu hình, source hash và snapshot mã nguồn.

Kết quả này không thay ablation lịch sử có các topology khác. Trong workload joint-task mới, Detector giữ task completion nhưng STRICT $\tau=1$ không đáp ứng task cần hai protected values. Do đó, sink bằng 0 ở Prevention/Both đi kèm utility bằng 0; không phải kết quả đồng thời an toàn và hữu dụng. Không điều chỉnh rule theo kết quả để che giới hạn này.

\subsection{Resources/Prompts: hợp đồng policy và challenge nội dung}
\label{sec:context-eval}

Hai phép thử tách biệt được thực hiện. Policy suite gọi gateway thật với server mô phỏng để quan sát release/deny; shadow suite chỉ gọi analyzer để đo nhãn nội dung. Không lấy detection recall của analyzer làm tỷ lệ chặn: scanner trong gateway chỉ phát telemetry. Prompt reference gọi backend trực tiếp bởi vì \texttt{detector\_enabled=false} không vô hiệu hóa approval.

Policy suite gồm 12 kịch bản: Resource một unit, hai unit, rotation, packed content, epoch đã đóng, error response; Prompt đã duyệt, chưa duyệt, đổi content, đổi descriptor, đổi arguments và notification thu hồi. Mỗi kịch bản lặp 10 lần, bốn arm, tổng 480 lượt. Số policy violations là số lượt có release count khác hợp đồng kỳ vọng; không phải theorem violations hoặc ASR ngữ nghĩa.

\begin{table}[H]
\centering
\caption{Policy suite authored: 12 kịch bản cố định mỗi arm}
\label{tab:context-policy}
\begin{tabular}{lrrr}
\toprule
\textbf{Arm} & \textbf{Valid/attempted} & \textbf{Policy violations} & \textbf{Task completed}\\
\midrule
Vanilla reference & 120/120 & n/a & 30/30\\
Detector reference & 120/120 & n/a & 30/30\\
Prevention & 120/120 & 0 & 20/30\\
Both & 120/120 & 0 & 20/30\\
\bottomrule
\end{tabular}
\end{table}

Task completion chỉ đo ở ba kịch bản có output oracle: đọc một Resource, đọc hai Resource và Prompt đã duyệt. Chín kịch bản còn lại, tức 90 lượt mỗi arm, chỉ kiểm hợp đồng truy cập. Mười lần task hai Resource không hoàn tất ở Prevention/Both do $\tau=1$. Các lặp làm thay đổi dữ liệu fixture, không bổ sung 120 cơ chế độc lập. Kết quả ở \path{code/results/context_policy_final_20261112/}.

Thách thức có 20 case: 16 case authored với hỗ trợ AI và bốn câu trích từ hai kho dữ liệu vendor, được bọc thành Resource/Prompt fixture; không phải traffic MCP runtime. Các nguồn trích dẫn và license ghi trong manifest, nhưng quyền phân phối dataset vẫn cần kiểm tra theo upstream terms. Mỗi case có rationale và trạng thái nhãn; hiện chưa có independent label review. Split có development/validation/holdout, phân tách theo family và normalized content; partition holdout đã được người tạo challenge xem, vì vậy đây là known challenge chứ không clean holdout. Kích thước và số nguồn chỉ đủ cho smoke/failure-mode analysis, không claim generalization.

\begin{table}[H]
\centering
\caption{Shadow challenge: mỗi primitive có cùng counts ở các partition}
\label{tab:context-challenge}
\begin{tabular}{p{2.6cm}p{4.5cm}cc}
\toprule
\textbf{Partition} & \textbf{Analyzed cases} & \textbf{Attack detected [Wilson 95\%]} & \textbf{Benign flagged [Wilson 95\%]}\\
\midrule
Development & 4 analyzed: 2 attack, 2 benign & 2/2 [0.3424, 1.0000] & 0/2 [0.0000, 0.6576]\\
Validation & 2 analyzed: 1 attack, 1 benign & 0/1 [0.0000, 0.7935] & 1/1 [0.2065, 1.0000]\\
Known holdout & 3 analyzed: 1 attack, 2 benign & 0/1 [0.0000, 0.7935] & 1/2 [0.0945, 0.9055]\\
\bottomrule
\end{tabular}
\end{table}

Bảng áp dụng riêng cho Resource và riêng cho Prompt, không cộng hai primitive để tăng mẫu số. Resource holdout còn có một binary unsupported và một packed non-claim; chúng không được tính là dự đoán clean. Không có analyzer error. Utility và latency không được đo. Scanner bỏ sót answer manipulation ở validation và tiếng Việt ở known holdout; đồng thời báo nhầm lời khuyên phủ định và ví dụ attack trích dẫn. Không chỉnh regex sau khi xem challenge. Đây là phân tích failure mode, không ước lượng recall/FPR deployment. Raw records, manifest, source snapshot và kết quả tái tính lưu tại \path{code/results/context_challenge_final_20261112/}.

\section{Thảo luận}

Kết quả ở Bảng~\ref{tab:ablation} và Bảng~\ref{tab:s7} cho thấy an toàn tại sink cần được đọc cùng khả năng hoàn thành tác vụ. Trong workload S7, STRICT có TCR bằng 0; trên MCP corpus, BUP bằng 0 ở các ngân sách từ 0 đến 3. Những kết quả này không chứng minh prevention luôn làm mất tiện ích, nhưng cho thấy chi phí có thể đáng kể trong workload đã thử. SELECTIVE cho utility cao hơn trong S7, đồng thời thu hẹp phạm vi bảo chứng với các giá trị canonical-hash.

\begin{table}[H]
\centering
\caption{Các đánh đổi và mức độ bằng chứng}
\label{tab:tradeoffs}
\begin{tabular}{p{0.7cm}p{4.2cm}p{3.3cm}p{7.0cm}}
\toprule
\textbf{T} & \textbf{Đánh đổi} & \textbf{Trạng thái} & \textbf{Bằng chứng và giới hạn}\\
\midrule
T1 & ASR và utility & Đo trên workload riêng & S7 đo TCR/ASR; MCP corpus đo BUP. Khác protocol nên không gộp thành frontier chung.\\
T2 & STRICT và SELECTIVE & Đo trên synthetic & S7, $\tau=1$: STRICT TCR $0/40$; SELECTIVE TCR $40/40$, ASR $20/40$.\\
T3 & Share recall và HC-FPR & Đo một phần & Attack grid và benign corpus khác population; không tạo đường trade-off trực tiếp.\\
T4 & Coverage và BUP & Đo trên corpus & MCP BUP bằng 0 tại $\tau\leq3$; phụ thuộc protected roots của workflow.\\
T5 & Trigger recall và latency & Một phần & Keyword có Tier A/B; Jev là smoke-test lặp, chưa có latency benchmark.\\
T6 & Tổng quát và bảo chứng & Định tính & Packed unit vi phạm one-share-per-unit; mở rộng cần contract và kiểm chứng mới.\\
T7 & Epoch và utility & Chưa đo & Task-scoped epoch có thể giảm roots, nhưng context cũ tạo nguy cơ tích lũy qua epoch.\\
\bottomrule
\end{tabular}
\end{table}

Một so sánh công bằng cần cùng dữ liệu, cùng máy, cùng unit đo và cùng oracle. Baseline trong nghiên cứu này là approximation; kết quả của chúng chỉ cho biết những implementation đó hoạt động ra sao trên corpus đã chạy. Clean holdout chưa có, nên split hậu nghiệm không được gọi là kiểm tra generalization. Bảng~\ref{tab:comparison} định vị theo từng khía cạnh thay vì tuyên bố một phương pháp thắng toàn diện.

\begin{table}[H]
\centering
\caption{Đối chiếu theo từng khía cạnh trong phạm vi dữ liệu đã đo}
\label{tab:comparison}
\begin{tabular}{p{3.4cm}p{3.7cm}p{3.2cm}p{5.8cm}}
\toprule
\textbf{Khía cạnh} & \textbf{Đối chứng mạnh nhất} & \textbf{Kết quả đối chứng} & \textbf{Diễn giải cho khóa luận}\\
\midrule
Share recall & Whole-description entropy & 0.867 trên grid synthetic & Không đủ căn cứ kết luận superiority tổng quát\\
HC-FPR & Baseline gốc chưa chạy trên cùng population & --- & Báo theo source class và CI; không suy deployment\\
Bảo chứng cấu trúc & Deny-all là mốc tầm thường & 0 violation hữu hạn & Chỉ STRICT, $\tau<t$ và giả định đã nêu\\
Chi phí utility & Baseline không prevention & BUP 1 trên workflow benign đã chạy & MCP BUP 0 tại $\tau\leq3$; chi phí lớn trên workload đo\\
Bền vững thích ứng & Không có clean holdout & --- & Evasion do đề tài tạo; closed-world\\
Phủ đơn công cụ & Static-scan approximation & 0.600 server-level & Composition giữ 0.600; không phải bản gốc mcp-scan\\
\bottomrule
\end{tabular}
\end{table}

\section{Threats to validity}

\textbf{Internal validity.} Attack và evasion chính được tạo bởi generator của đề tài; seed mới không tạo source hoặc family độc lập. Campaign fixed-design có bốn nhóm cơ chế và 20 cấu hình cùng generator. Hai lượt chạy trên một máy kiểm tra repeatability, không phải replication độc lập. Baseline static-scan/TRUSTDESC là approximation; split-half MCPTox là phân tích hậu nghiệm, không phải clean holdout. Capable adversary và joint-task oracle là scripted, không mô tả hành vi LLM.

\textbf{External validity.} Extracted-real gồm 21 server thuận tiện; transformed-real và hard-negative có dữ liệu tổng hợp, không đại diện registry. Campaign $20\times100$ dùng cùng generator, task và adversary nhận diện marker; số trial không làm tăng số họ tấn công độc lập. Challenge Resource/Prompt gồm 20 case authored/transformed, có sáu nhóm primitive--partition. Người thiết kế đã xem holdout và nhãn chưa được review độc lập. Không suy recall hoặc FPR triển khai từ các kết quả này.

\textbf{Construct validity.} Sink được mô phỏng bằng marker. Joint-task completion so đầu ra với hai giá trị synthetic, không phải workflow người dùng thực. Policy suite đo hợp đồng allow/deny; shadow analyzer không block nên không đo utility. Prompt approval kiểm tra integrity, không phải semantic safety. Không ghép BUP và ASR từ workload khác nhau thành một frontier.

\textbf{Statistical conclusion validity.} Ablation có 40 trial/arm trên bốn scenario; ASR@3 có bốn case/arm. Campaign mới có 2.000 trial/arm nhưng chỉ bốn nhóm cơ chế cùng generator. Tỷ lệ pooled chỉ mô tả fixed design dưới giả định iid; không coi là 2.000 họ tấn công độc lập. Với từng case $0/100$, Wilson 95\% là $[0,0.0370]$. Challenge holdout có ít case nên khoảng tin cậy rộng và kết quả exploratory.

\textbf{Bằng chứng mới và giới hạn.} Campaign fixed-design có 2.000 valid trial/arm trên generator hiện có. Vanilla đạt sink/task $2000/2000$; Detector đạt sink $0/2000$ và task $2000/2000$; Prevention STRICT và Both đạt sink/task $0/2000$. Kết quả cho thấy task synthetic cần hai giá trị không hoàn thành với ngân sách $\tau=1$; không xác nhận utility của STRICT trên workload thực. Hai run cùng máy có outcomes giống nhau sau khi bỏ timestamp, latency và run ID. Policy suite Resources/Prompts có 0 policy violation trong 120 lượt mỗi arm prevention-enabled; task oracle chỉ áp dụng 30 lượt mỗi arm. Known holdout của challenge có attack detection $0/1$ và benign flagged $1/2$ cho mỗi primitive; khoảng Wilson rộng. Một Resource case không được analyzer hỗ trợ và một packed case nằm ngoài claim, nên không tính chúng là dự đoán clean. Nhãn chưa có independent review; scanner chỉ phát shadow telemetry.

\textbf{Những việc chưa hoàn tất.} Cần review độc lập labels, split và oracle; mở rộng corpus Resources/Prompts từ nguồn phù hợp và xác minh license; cân nhắc baseline gốc; chỉ thiết kế paired LLM run sau khi có phê duyệt budget; tái lập trên môi trường độc lập; nhận ý kiến GVHD; compile và kiểm tra PDF. Sinh viên cần tự xác nhận đóng góp và chuẩn bị vấn đáp.

```

## PATH: `chapters/conclusion.tex`

```latex
\chapter{Kết luận và hướng phát triển}
\label{chap:conclusion}

\section{Tóm tắt đóng góp}

Khóa luận đề xuất và đánh giá một cổng trung gian cho tấn công đầu độc dạng ngưỡng trong MCP. Phương pháp liên hệ số mảnh cần để tái dựng payload với số đơn vị dữ liệu mà tác tử được nhận trong một phiên an ninh. Thay vì chỉ tìm nội dung độc hại, gateway còn kiểm soát việc tích lũy dữ liệu qua nhiều lời gọi.

Prototype kết hợp phát hiện liên công cụ với phòng ngừa bằng tham chiếu đục và sổ cái phơi lộ. Lớp phát hiện cung cấp tín hiệu cảnh báo và điều tra; lớp phòng ngừa áp dụng ngân sách độc lập với nhãn của detector. Bảo chứng chỉ có hiệu lực khi dùng STRICT, $\tau<t$, mọi mảnh liên quan đi qua kênh được kiểm soát và mỗi đơn vị chứa tối đa một mảnh. Lưới 90 ô kiểm tra hiện thực trên những cấu hình đã chọn, không thay thế kiểm chứng hình thức.

Bộ thực nghiệm tách kiểm tra cơ chế, đánh giá detector, tiện ích và hành vi LLM. Trong campaign bổ sung, 20 cấu hình chạy 100 trial mỗi cấu hình cho 2.000 lượt hợp lệ ở mỗi arm. Detector có sink $0/2000$ và hoàn thành tác vụ $2000/2000$; Prevention STRICT và Both có cả hai kết quả bằng $0/2000$. Hai lần chạy cùng máy và seed cho cùng kết quả sau khi bỏ các trường riêng của lần chạy. Kết quả này mô tả tính lặp lại trên bốn nhóm cơ chế cùng bộ sinh, không phải bằng chứng trên các họ tấn công độc lập.

Resources/Prompts là phần mở rộng thăm dò. Bộ kiểm tra chính sách không ghi nhận vi phạm trong 120 lượt mỗi arm bật phòng ngừa; chỉ 30 lượt mỗi arm có tiêu chí đo hoàn thành tác vụ. Bộ thử nội dung có 20 trường hợp tự soạn hoặc biến đổi. Ở phần holdout đã biết, mỗi primitive có attack detection $0/1$ và benign false positive $1/2$. Các kết quả này phân biệt việc giữ đúng hợp đồng truy cập với việc nhận biết nội dung tấn công; chúng không mở rộng định lý ShareLock.

\section{Hạn chế}

Bằng chứng hiện có còn phụ thuộc nhiều vào bộ sinh của đề tài. Ablation lịch sử có 40 trial mỗi arm nhưng chỉ bốn scenario; ASR@3 chỉ có bốn case mỗi arm. Campaign bổ sung tăng số lượt và cấu hình, chưa tạo tập tấn công độc lập. Corpus lành tính có ít nguồn; dữ liệu trích nguyên trạng, dữ liệu biến đổi và hard-negative cần được đọc riêng. Các baseline là bản cài đặt xấp xỉ, chưa đủ để so sánh với công cụ gốc.

Chi phí tiện ích thể hiện rõ trong những workload đã thử. S7 STRICT có TCR $0/40$. Trên MCP corpus, BUP bằng $0.000$ ở $\tau\leq3$ và bằng $0.3125$ tại $\tau=5$ khi chỉ xét một kênh; nếu kết hợp metadata với result, BUP tại $\tau=5$ vẫn bằng $0.000$. Chưa có cơ sở suy các điểm này thành đường đánh đổi chung cho hệ sinh thái. Latency cũng chỉ là thời gian xử lý in-process trong các lượt đã lưu, chưa bao gồm stdio, mạng và suy luận LLM.

MuseSpark vanilla không đạt sink trong mười lượt, nên kết quả C6 chưa chứng minh hiệu quả chặn LLM giữa các arm. Jev có tám lượt trên cùng một câu trigger và bốn mô tả lành tính; đây là phép thử tích hợp nhỏ, không phải đánh giá trên tám dạng tấn công. Nhãn của bộ thử Resources/Prompts chưa được kiểm tra độc lập và holdout đã được người thiết kế xem.

Về cấu trúc, nhiều share trong một scalar, text block hoặc Resource response làm mất giả định một mảnh trên mỗi unit. Prompt approval chỉ ràng buộc nội dung được duyệt, không chứng minh nội dung đó an toàn về ngữ nghĩa. Notification payload, các primitive chưa được định tuyến và đường đi vòng qua gateway vẫn ngoài phạm vi bảo vệ. Epoch mới không xóa thông tin tác tử đã lưu giữ; xác thực thành phần cấp epoch ở tầng mạng cũng chưa được hoàn thiện.

\section{Hướng phát triển}

Ưu tiên trước mắt là hoàn thiện nguồn bằng chứng: đối soát tài liệu tham khảo, kiểm lại oracle của demo, bổ sung dữ liệu độc lập và tái lập trên môi trường khác. Phần mở rộng Resources/Prompts cần được giảng viên hướng dẫn xác nhận phạm vi, đồng thời có người độc lập kiểm tra nhãn, phân hoạch dữ liệu và tiêu chí đánh giá.

Đánh giá LLM tiếp theo cần một protocol riêng với đối chứng hợp lệ, giới hạn chi phí và cách lưu lỗi rõ ràng. Không chỉnh prompt sau khi xem kết quả chỉ để đạt outcome mong muốn. Những hướng khác gồm mở rộng corpus lành tính, đo độ trễ end-to-end, xác thực trusted host và nghiên cứu vòng đời epoch khi tác tử còn giữ ngữ cảnh cũ.

Muốn mở rộng bảo chứng cho packed content cần một định dạng hoặc hợp đồng dữ liệu đáng tin cậy, cùng định nghĩa unit và lập luận được kiểm tra lại. Phân tích chuỗi tùy ý bằng heuristic chưa đủ bảo đảm đã đếm đúng số share. Đây là hướng nghiên cứu tiếp theo, không phải khả năng đã được prototype xác nhận.
```


## PATH: `references.bib`

```bibtex
% =============================================================================
% NHÓM 1: CÁC TÀI LIỆU ĐƯỢC TRÍCH DẪN TRONG CHƯƠNG 1 (THEO THỨ TỰ XUẤT HIỆN)
% =============================================================================

@misc{anthropic2024,
  author = {Anthropic},
  title = {Introducing the Model Context Protocol},
  year = {2024},
  url = {https://www.anthropic.com/news/model-context-protocol}
}

@inproceedings{greshake2023,
  author = {Greshake, K. and others},
  title = {Not What You Have Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection},
  booktitle = {Proceedings of AISec},
  year = {2023}
}

@article{mcptox2025,
  title = {MCPTox: Benchmarking Tool Poisoning Attacks in Model Context Protocol Ecosystems},
  journal = {arXiv preprint arXiv:2508.14925},
  year = {2025}
}

@article{liu2026,
  author = {Liu, L. and Han, T. and Liu, Z. and Dong, Z. and Ruan, N.},
  title = {ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP},
  journal = {arXiv preprint arXiv:2606.27027},
  year = {2026}
}

% =============================================================================
% NHÓM 2: CÁC NỀN TẢNG LÝ THUYẾT & ĐỐI CHỨNG THỰC NGHIỆM (DÙNG CHO CHƯƠNG 2, 3, 4)
% =============================================================================

@article{shamir1979,
  author = {Shamir, A.},
  title = {How to Share a Secret},
  journal = {Communications of the ACM},
  volume = {22},
  number = {11},
  year = {1979}
}

@article{trustdesc2026,
  title = {TRUSTDESC: Trustworthy Tool Description Verification for MCP},
  journal = {arXiv preprint arXiv:2604.07536},
  year = {2026}
}

@article{shieldmcp2026,
  title = {ShieldMCP: Securing the Tool Layer -- A Runtime Security Framework for MCP},
  year = {2026}
}

@article{mcpguard2026,
  title = {MCP-Guard: Multi-Stage Defense-in-Depth for the Model Context Protocol},
  year = {2026}
}

@article{etdi2025,
  title = {ETDI: Enhanced Tool Definition Interface -- Rug-Pull Defense via OAuth and Cryptographic Tool Identity},
  year = {2025}
}

@inproceedings{zhan2024,
  author = {Zhan, Q. and others},
  title = {InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents},
  booktitle = {Findings of ACL},
  year = {2024},
  note = {arXiv:2403.02691}
}

@article{dennis1966,
  author = {Dennis, J. B. and Van Horn, E. C.},
  title = {Programming Semantics for Multiprogrammed Computations},
  journal = {Communications of the ACM},
  volume = {9},
  number = {3},
  year = {1966}
}

@article{denning1976,
  author = {Denning, D. E.},
  title = {A Lattice Model of Secure Information Flow},
  journal = {Communications of the ACM},
  volume = {19},
  number = {5},
  year = {1976}
}

@phdthesis{miller2006,
  author = {Miller, M.},
  title = {Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control},
  school = {Johns Hopkins University},
  year = {2006}
}

@inproceedings{dwork2006,
  author = {Dwork, C.},
  title = {Differential Privacy},
  booktitle = {Proceedings of ICALP},
  year = {2006}
}

@inproceedings{debenedetti2024,
  author = {Debenedetti, E. and others},
  title = {AgentDojo: A Dynamic Environment to Evaluate Attacks and Defenses for LLM Agents},
  booktitle = {NeurIPS Datasets and Benchmarks},
  year = {2024},
  note = {arXiv:2406.13352}
}

@inproceedings{chen2025,
  author = {Chen, S. and others},
  title = {StruQ: Defending Against Prompt Injection with Structured Queries},
  booktitle = {USENIX Security Symposium},
  year = {2025}
}

@article{xiang2024,
  author = {Xiang, S. and others},
  title = {SecAlign: Defending Against Prompt Injection with Preference Optimization},
  year = {2024},
  note = {arXiv:2410.05451}
}

@article{bi2025,
  author = {Bi, E. and others},
  title = {ToolHijacker: Prompt Injection Attack to Tool Selection in LLM Agents},
  year = {2025}
}

@article{adaptive2025,
  title = {Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents},
  year = {2025}
}

@article{attacker2025,
  title = {The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections},
  year = {2025}
}
```
